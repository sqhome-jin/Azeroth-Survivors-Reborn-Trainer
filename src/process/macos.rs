//! macOS process access through libproc and Mach task ports.
//!
//! `task_for_pid` only succeeds when this executable is signed with the
//! `com.apple.security.cs.debugger` entitlement and the game is not protected
//! by the hardened runtime. The release build is signed that way; the error
//! messages below explain the requirement when it is missing.
use std::{
    fs, io,
    ops::Range,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

use mach2::{
    exception_types::{
        EXC_MASK_ARITHMETIC, EXC_MASK_BAD_ACCESS, EXC_MASK_BAD_INSTRUCTION, EXC_MASK_BREAKPOINT,
        EXC_MASK_CRASH, EXCEPTION_DEFAULT, MACH_EXCEPTION_CODES,
    },
    kern_return::{
        KERN_FAILURE, KERN_PROTECTION_FAILURE, KERN_SUCCESS, KERN_TERMINATED, kern_return_t,
    },
    mach_port::{
        mach_port_allocate, mach_port_deallocate, mach_port_destroy, mach_port_insert_right,
    },
    message::{
        MACH_MSG_TYPE_MAKE_SEND, MACH_RCV_MSG, MACH_RCV_TIMED_OUT, MACH_RCV_TIMEOUT,
        MACH_SEND_INVALID_DEST, mach_msg, mach_msg_destroy, mach_msg_header_t,
        mach_msg_type_number_t,
    },
    port::{MACH_PORT_NULL, MACH_PORT_RIGHT_RECEIVE, mach_port_t},
    structs::arm_thread_state64_t,
    task::{task_suspend, task_threads},
    thread_act::{
        thread_get_state, thread_resume, thread_set_exception_ports, thread_set_state,
        thread_suspend,
    },
    thread_status::ARM_THREAD_STATE64,
    traps::{mach_task_self, task_for_pid},
    vm::{
        mach_vm_allocate, mach_vm_deallocate, mach_vm_read_overwrite, mach_vm_region_recurse,
        mach_vm_write,
    },
    vm_prot::{VM_PROT_EXECUTE, VM_PROT_READ},
    vm_region::vm_region_submap_info_64,
    vm_statistics::{VM_FLAGS_ANYWHERE, VM_MEMORY_STACK},
    vm_types::{mach_vm_address_t, mach_vm_size_t, natural_t},
};

unsafe extern "C" {
    fn thread_create(parent_task: mach_port_t, child_act: *mut mach_port_t) -> kern_return_t;
    fn thread_terminate(target_act: mach_port_t) -> kern_return_t;
    fn pthread_create_from_mach_thread(
        thread: *mut libc::pthread_t,
        attr: *const libc::pthread_attr_t,
        start: usize,
        arg: usize,
    ) -> libc::c_int;
}

/// Native addresses (in the game) that a locked remote call sequence needs.
pub(crate) struct RemoteMutexPlan {
    pub mutex: usize,
    pub try_lock: usize,
    pub unlock: usize,
    /// A `ret` instruction; a call returns by reaching it with `lr` set to it.
    pub return_pc: usize,
    /// A branch-to-self instruction used as the helper thread's entry point.
    pub idle_pc: usize,
}

use super::{AZEROTH_SURVIVORS_EXE, GAME_EXE, GameTarget, Games, Session, same_path};

const LAUNCHER: &str = "AzerothSurvivorsLauncher";
const BUNDLE_ID: &str = "com.azreborn.survivors";
const PROC_ALL_PIDS: u32 = 1;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_EXECUTE: u32 = 2;

fn mach_error(code: kern_return_t, action: &str) -> io::Error {
    let detail = match code {
        KERN_FAILURE => "access was refused",
        KERN_PROTECTION_FAILURE => "memory protection refused the access",
        _ => "the kernel returned an error",
    };
    io::Error::other(format!("{action}: {detail} (kern_return {code})."))
}

/// Default location of the selected game binary.
pub fn default_game_path(target: GameTarget) -> Option<PathBuf> {
    let path = match target {
        GameTarget::Reborn => PathBuf::from(std::env::var_os("HOME")?)
            .join("Library/Application Support/Azeroth Survivors")
            .join(GAME_EXE),
        GameTarget::AzerothSurvivors => {
            PathBuf::from("/Applications/AzerothSurvivors-macos").join(AZEROTH_SURVIVORS_EXE)
        }
    };
    path.is_file().then_some(path)
}

struct Task {
    port: mach_port_t,
    owned: bool,
}

impl Task {
    fn open(session: &Session) -> io::Result<Self> {
        let task = if session.pid == std::process::id() {
            Self {
                port: unsafe { mach_task_self() },
                owned: false,
            }
        } else {
            let mut port = MACH_PORT_NULL;
            let code = unsafe { task_for_pid(mach_task_self(), session.pid as i32, &mut port) };
            if code != KERN_SUCCESS {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "macOS refused access to the game process (kern_return {code}). \
                         The trainer must be signed with the debugger entitlement and run \
                         by an administrator or a member of the _developer group."
                    ),
                ));
            }
            Self { port, owned: true }
        };
        if identity(session.pid, session.target)? != *session {
            return Err(io::Error::other("Game process identity changed."));
        }
        Ok(task)
    }

    fn read(&self, address: usize, bytes: &mut [u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let mut count: mach_vm_size_t = 0;
        // The destination is a local slice; the kernel copies into it synchronously.
        let code = unsafe {
            mach_vm_read_overwrite(
                self.port,
                address as mach_vm_address_t,
                bytes.len() as mach_vm_size_t,
                bytes.as_mut_ptr() as mach_vm_address_t,
                &mut count,
            )
        };
        if code != KERN_SUCCESS {
            Err(mach_error(code, "Game memory read failed"))
        } else if count != bytes.len() as mach_vm_size_t {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Partial game memory read.",
            ))
        } else {
            Ok(())
        }
    }

    fn regions(&self) -> impl Iterator<Item = Region> + '_ {
        let mut address: mach_vm_address_t = 0;
        let mut depth: natural_t = 0;
        std::iter::from_fn(move || {
            loop {
                let mut size: mach_vm_size_t = 0;
                let mut info = vm_region_submap_info_64::default();
                let mut count = vm_region_submap_info_64::count();
                // `info` is a correctly sized out-parameter for the requested count.
                let code = unsafe {
                    mach_vm_region_recurse(
                        self.port,
                        &mut address,
                        &mut size,
                        &mut depth,
                        (&mut info as *mut vm_region_submap_info_64).cast(),
                        &mut count,
                    )
                };
                if code != KERN_SUCCESS {
                    return None;
                }
                if info.is_submap != 0 {
                    depth += 1;
                    continue;
                }
                let region = Region {
                    range: address as usize..(address + size) as usize,
                    protection: info.protection,
                    tag: info.user_tag,
                };
                address += size;
                return Some(region);
            }
        })
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        if self.owned {
            // The port was received from task_for_pid and is released exactly once.
            unsafe { mach_port_deallocate(mach_task_self(), self.port) };
        }
    }
}

struct Region {
    range: Range<usize>,
    protection: i32,
    tag: u32,
}

impl Region {
    fn readable(&self) -> bool {
        self.protection & VM_PROT_READ != 0
    }
}

fn proc_path(pid: u32) -> io::Result<PathBuf> {
    let mut buffer = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let length =
        unsafe { libc::proc_pidpath(pid as i32, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
    if length <= 0 {
        return Err(io::Error::last_os_error());
    }
    buffer.truncate(length as usize);
    Ok(PathBuf::from(String::from_utf8_lossy(&buffer).into_owned()))
}

fn bsd_info(pid: u32) -> io::Result<libc::proc_bsdinfo> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    // The kernel fills the struct up to `size` bytes.
    let written = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    if written != size {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

fn identity(pid: u32, target: GameTarget) -> io::Result<Session> {
    let info = bsd_info(pid)?;
    Ok(Session {
        pid,
        created: info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec,
        path: proc_path(pid)?,
        target,
    })
}

#[cfg(test)]
pub(crate) fn current_session_for_test() -> Session {
    identity(std::process::id(), GameTarget::Reborn).expect("current process session")
}

fn process_name(info: &libc::proc_bsdinfo) -> String {
    let bytes: Vec<u8> = info
        .pbi_name
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| byte as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn discover(target: GameTarget) -> io::Result<Games> {
    let needed = unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return Err(io::Error::last_os_error());
    }
    let mut pids = vec![0i32; needed as usize / std::mem::size_of::<i32>() + 64];
    let bytes = unsafe {
        libc::proc_listpids(
            PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr().cast(),
            (pids.len() * std::mem::size_of::<i32>()) as i32,
        )
    };
    if bytes <= 0 {
        return Err(io::Error::last_os_error());
    }
    pids.truncate(bytes as usize / std::mem::size_of::<i32>());
    let exe_name = target.exe_name();
    let mut games = Games::default();
    for pid in pids.into_iter().filter(|&pid| pid > 0) {
        let Ok(info) = bsd_info(pid as u32) else {
            continue;
        };
        if info.pbi_status == libc::SZOMB || process_name(&info) != exe_name {
            continue;
        }
        match proc_path(pid as u32) {
            Ok(path) => games.sessions.push(Session {
                pid: pid as u32,
                created: info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec,
                path,
                target,
            }),
            Err(_) => games.inaccessible += 1,
        }
    }
    Ok(games)
}

/// Starts the selected game (via official launcher for Reborn, or directly for AzerothSurvivors).
pub fn launch(path: &Path, target: GameTarget) -> io::Result<Session> {
    let path = path.canonicalize()?;
    let exe_name = target.exe_name();
    if !path.is_file() || path.file_name().is_none_or(|name| name != exe_name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Choose the {exe_name} binary."),
        ));
    }
    if discover(target)?.running() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} is already running.", target.display_name()),
        ));
    }
    let mut child = match target {
        GameTarget::Reborn => {
            let launcher = path.with_file_name(LAUNCHER);
            if launcher.is_file() {
                Command::new(&launcher)
                    .current_dir(path.parent().expect("canonical executable parent"))
                    .spawn()?
            } else {
                Command::new("/usr/bin/open")
                    .arg("-b")
                    .arg(BUNDLE_ID)
                    .spawn()?
            }
        }
        GameTarget::AzerothSurvivors => Command::new(&path)
            .current_dir(path.parent().expect("canonical executable parent"))
            .spawn()?,
    };
    // Reap the child when it exits so it never lingers as a zombie.
    thread::spawn(move || {
        let _ = child.wait();
    });
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(500));
        let games = discover(target)?;
        if let Some(session) = games.select(Some(&path), None) {
            if !same_path(&session.path, &path) {
                return Err(io::Error::other("The launched process identity changed."));
            }
            return Ok(session.clone());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "The launcher did not start {} within two minutes.",
            target.display_name()
        ),
    ))
}

pub fn stop(session: &Session) -> io::Result<()> {
    if identity(session.pid, session.target)? != *session {
        return Err(io::Error::other("Game process identity changed."));
    }
    if unsafe { libc::kill(session.pid as i32, libc::SIGTERM) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn isolate_task(task: &Task, session: &Session) -> io::Result<()> {
    let code = unsafe { task_suspend(task.port) };
    if code != KERN_SUCCESS {
        return Err(mach_error(code, "Pausing the game task failed"));
    }
    if identity(session.pid, session.target)? != *session {
        return Err(io::Error::other("Game process identity changed."));
    }
    if unsafe { libc::kill(session.pid as i32, libc::SIGSTOP) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn isolated_error(task: &Task, session: &Session, error: io::Error) -> io::Error {
    match isolate_task(task, session) {
        Ok(()) => io::Error::other(format!(
            "Game helper failed: {error}. The game was paused; quit and restart it."
        )),
        Err(isolation) => io::Error::other(format!(
            "Game helper failed: {error}. Pausing the game failed: {isolation}. Quit the game immediately."
        )),
    }
}

pub struct Reader(Task);

impl Reader {
    pub fn open(session: &Session) -> io::Result<Self> {
        Task::open(session).map(Self)
    }

    /// Address of the game's Mach-O header, which is the `__TEXT` segment start.
    pub fn module_base(&self, session: &Session) -> io::Result<usize> {
        if identity(session.pid, session.target)? != *session {
            return Err(io::Error::other("Game process identity changed."));
        }
        let mut header = [0u8; 16];
        for region in self.0.regions() {
            if !region.readable() || region.protection & VM_PROT_EXECUTE == 0 {
                continue;
            }
            if self.0.read(region.range.start, &mut header).is_err()
                || u32::from_le_bytes(header[..4].try_into().unwrap()) != MH_MAGIC_64
                || u32::from_le_bytes(header[12..16].try_into().unwrap()) != MH_EXECUTE
            {
                continue;
            }
            let mut name = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
            let length = unsafe {
                libc::proc_regionfilename(
                    session.pid as i32,
                    region.range.start as u64,
                    name.as_mut_ptr().cast(),
                    name.len() as u32,
                )
            };
            if length > 0 {
                name.truncate(length as usize);
                let mapped = PathBuf::from(String::from_utf8_lossy(&name).into_owned());
                if same_path(&mapped, &session.path) {
                    return Ok(region.range.start);
                }
            }
        }
        Err(io::Error::other(
            "Could not locate the running game module.",
        ))
    }

    pub fn read(&self, address: usize, bytes: &mut [u8]) -> io::Result<()> {
        self.0.read(address, bytes)
    }

    pub fn scan_readable(
        &self,
        stop: &std::sync::atomic::AtomicBool,
        mut visit: impl FnMut(usize, &[u8]),
    ) -> io::Result<()> {
        const CHUNK: usize = 1024 * 1024;
        let regions: Vec<Range<usize>> = self
            .0
            .regions()
            .filter(|region| {
                region.readable()
                    && region.tag != VM_MEMORY_STACK
                    && (region.protection & VM_PROT_EXECUTE == 0)
                    && (region.protection & mach2::vm_prot::VM_PROT_WRITE != 0)
                    && region.range.len() <= 64 * 1024 * 1024
            })
            .map(|region| region.range)
            .collect();
        let mut buffer = vec![0u8; CHUNK];
        for range in regions {
            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Search stopped.",
                ));
            }
            let mut cursor = range.start;
            while cursor < range.end {
                let len = (range.end - cursor).min(CHUNK);
                if self.0.read(cursor, &mut buffer[..len]).is_ok() {
                    visit(cursor, &buffer[..len]);
                }
                cursor += len;
            }
        }
        Ok(())
    }

    pub(crate) fn write_value(&self, address: usize, value: &[u8]) -> io::Result<()> {
        self.0.write(address, value)
    }

    pub(crate) fn remote_call(
        &self,
        function: usize,
        arg0: usize,
        arg1: usize,
        return_pc: usize,
    ) -> io::Result<()> {
        self.0.remote_call(function, arg0, arg1, return_pc)
    }

    /// Runs `work` on a dedicated game pthread that holds `plan.mutex`.
    /// The mutex is always released by the same thread before it exits.
    pub(crate) fn with_remote_mutex<R>(
        &self,
        plan: &RemoteMutexPlan,
        cancel: &std::sync::atomic::AtomicBool,
        work: impl FnOnce(&mut RemoteCalls<'_>) -> io::Result<R>,
    ) -> io::Result<R> {
        let mut guard = RemoteMutex {
            calls: RemoteCalls::pthread(&self.0, plan.return_pc, plan.idle_pc)?,
            mutex: plan.mutex,
            unlock: plan.unlock,
            locked: false,
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        while !guard.locked {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Apply cancelled.",
                ));
            }
            guard.locked = guard.calls.call(plan.try_lock, plan.mutex, 0)? as u32 & 0xff == 1;
            if !guard.locked {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "The game is busy; try again.",
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
        let result = work(&mut guard.calls);
        match (result, guard.release()) {
            (result, Ok(())) => result,
            (_, Err(error)) => Err(error),
        }
    }

    pub(crate) fn remote_pthread(
        &self,
        session: &Session,
        return_pc: usize,
        idle_pc: usize,
    ) -> io::Result<RemoteCalls<'_>> {
        RemoteCalls::guarded_pthread(&self.0, session, return_pc, idle_pc)
    }

    pub(crate) fn isolate(&self, session: &Session) -> io::Result<()> {
        isolate_task(&self.0, session)
    }

    pub(crate) fn ensure_running(&self, session: &Session) -> io::Result<()> {
        if identity(session.pid, session.target)? != *session {
            return Err(io::Error::other("Game process identity changed."));
        }
        if bsd_info(session.pid)?.pbi_status == libc::SSTOP {
            return Err(io::Error::other(
                "The game is paused at the process level. Quit and restart it before applying stats.",
            ));
        }
        Ok(())
    }

    pub fn stacks(&self, session: &Session) -> io::Result<Vec<Range<usize>>> {
        if identity(session.pid, session.target)? != *session {
            return Err(io::Error::other("Game process identity changed."));
        }
        let regions: Vec<_> = self
            .0
            .regions()
            .filter(|region| region.readable() && region.range.len() <= 16 * 1024 * 1024)
            .collect();
        let mut stacks: Vec<Range<usize>> = regions
            .iter()
            .filter(|region| region.tag == VM_MEMORY_STACK)
            .map(|region| region.range.clone())
            .collect();
        // Some game threads keep the live Game object on stacks that are not
        // tagged VM_MEMORY_STACK. Include every readable region that currently
        // holds a thread SP so those still get scanned.
        for sp in thread_stack_pointers(self.0.port)? {
            if let Some(region) = regions.iter().find(|region| region.range.contains(&sp))
                && !stacks.iter().any(|range| range.start == region.range.start)
            {
                stacks.push(region.range.clone());
            }
        }
        Ok(stacks)
    }
}

fn thread_stack_pointers(task: mach_port_t) -> io::Result<Vec<usize>> {
    let mut threads = std::ptr::null_mut();
    let mut count: mach_msg_type_number_t = 0;
    let code = unsafe { task_threads(task, &mut threads, &mut count) };
    if code != KERN_SUCCESS {
        return Err(mach_error(code, "Listing game threads failed"));
    }
    struct ThreadList {
        threads: *mut mach_port_t,
        count: mach_msg_type_number_t,
    }
    impl Drop for ThreadList {
        fn drop(&mut self) {
            if self.threads.is_null() || self.count == 0 {
                return;
            }
            for index in 0..self.count as usize {
                let thread = unsafe { *self.threads.add(index) };
                unsafe { mach_port_deallocate(mach_task_self(), thread) };
            }
            let bytes =
                self.count as mach_vm_size_t * std::mem::size_of::<mach_port_t>() as mach_vm_size_t;
            unsafe {
                mach_vm_deallocate(mach_task_self(), self.threads as mach_vm_address_t, bytes);
            }
        }
    }
    let list = ThreadList { threads, count };
    let mut pointers = Vec::with_capacity(count as usize);
    for index in 0..count as usize {
        let thread = unsafe { *list.threads.add(index) };
        let mut state = arm_thread_state64_t::new();
        let mut state_count = arm_thread_state64_t::count();
        let code = unsafe {
            thread_get_state(
                thread,
                ARM_THREAD_STATE64,
                (&mut state as *mut arm_thread_state64_t).cast(),
                &mut state_count,
            )
        };
        if code == KERN_SUCCESS && state.__sp != 0 {
            pointers.push(state.__sp as usize);
        }
    }
    Ok(pointers)
}

impl Task {
    fn write(&self, address: usize, value: &[u8]) -> io::Result<()> {
        let code = unsafe {
            mach_vm_write(
                self.port,
                address as mach_vm_address_t,
                value.as_ptr() as libc::uintptr_t,
                value.len() as mach_msg_type_number_t,
            )
        };
        if code != KERN_SUCCESS {
            return Err(mach_error(code, "Stat write failed"));
        }
        Ok(())
    }

    fn remote_call(
        &self,
        function: usize,
        arg0: usize,
        arg1: usize,
        return_pc: usize,
    ) -> io::Result<()> {
        let stack = RemoteStack::allocate(self.port)?;
        let mut thread = MACH_PORT_NULL;
        let code = unsafe { thread_create(self.port, &mut thread) };
        if code != KERN_SUCCESS {
            return Err(mach_error(code, "Creating the game call thread failed"));
        }
        let helper = HelperThread(thread);
        let exceptions = ExceptionPort::open()?;
        let mask = EXC_MASK_BAD_ACCESS
            | EXC_MASK_BAD_INSTRUCTION
            | EXC_MASK_ARITHMETIC
            | EXC_MASK_BREAKPOINT
            | EXC_MASK_CRASH;
        let code = unsafe {
            thread_set_exception_ports(
                helper.0,
                mask,
                exceptions.0,
                (EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES) as i32,
                ARM_THREAD_STATE64,
            )
        };
        if code != KERN_SUCCESS {
            return Err(mach_error(code, "Protecting the game call thread failed"));
        }
        let mut state = arm_thread_state64_t::new();
        state.__x[0] = arg0 as u64;
        state.__x[1] = arg1 as u64;
        state.__sp = stack.top as u64;
        state.__pc = function as u64;
        state.__lr = return_pc as u64;
        let code = unsafe {
            thread_set_state(
                helper.0,
                ARM_THREAD_STATE64,
                (&mut state as *mut arm_thread_state64_t).cast(),
                arm_thread_state64_t::count(),
            )
        };
        if code != KERN_SUCCESS {
            return Err(mach_error(code, "Preparing the game call failed"));
        }
        let code = unsafe { thread_resume(helper.0) };
        if code != KERN_SUCCESS {
            return Err(mach_error(code, "Starting the game call failed"));
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if exceptions.pending()? {
                let mut current = arm_thread_state64_t::new();
                let mut count = arm_thread_state64_t::count();
                let _ = unsafe {
                    thread_get_state(
                        helper.0,
                        ARM_THREAD_STATE64,
                        (&mut current as *mut arm_thread_state64_t).cast(),
                        &mut count,
                    )
                };
                crate::diagnostic_log::event(
                    "apply.reseal_fault",
                    format_args!("pc={:#x} lr={:#x}", current.__pc, current.__lr),
                );
                return Err(io::Error::other(
                    "The game rejected the state update before it completed.",
                ));
            }
            let mut current = arm_thread_state64_t::new();
            let mut count = arm_thread_state64_t::count();
            let code = unsafe {
                thread_get_state(
                    helper.0,
                    ARM_THREAD_STATE64,
                    (&mut current as *mut arm_thread_state64_t).cast(),
                    &mut count,
                )
            };
            if code == KERN_SUCCESS && current.__pc == return_pc as u64 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "The game state update did not finish.",
                ));
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
}

struct RemoteStack {
    task: mach_port_t,
    address: mach_vm_address_t,
    size: mach_vm_size_t,
    top: usize,
}

/// A suspended game thread that executes one native call at a time and parks on
/// `return_pc`. With `pthread` set it is a real pthread, so libpthread locks
/// and the game's allocator work (a bare Mach thread has no TSD).
pub(crate) struct RemoteCalls<'a> {
    helper: HelperThread,
    exceptions: ExceptionPort,
    stack: RemoteStack,
    _task: &'a Task,
    return_pc: usize,
    pthread: bool,
}

impl<'a> RemoteCalls<'a> {
    fn bare(task: &'a Task, return_pc: usize) -> io::Result<Self> {
        let stack = RemoteStack::allocate(task.port)?;
        let mut thread = MACH_PORT_NULL;
        let code = unsafe { thread_create(task.port, &mut thread) };
        if code != KERN_SUCCESS {
            return Err(mach_error(code, "Creating the game call thread failed"));
        }
        Self::from_helper(task, HelperThread(thread), stack, return_pc, false)
    }

    fn from_helper(
        task: &'a Task,
        helper: HelperThread,
        stack: RemoteStack,
        return_pc: usize,
        pthread: bool,
    ) -> io::Result<Self> {
        let exceptions = ExceptionPort::open()?;
        let mask = EXC_MASK_BAD_ACCESS
            | EXC_MASK_BAD_INSTRUCTION
            | EXC_MASK_ARITHMETIC
            | EXC_MASK_BREAKPOINT
            | EXC_MASK_CRASH;
        let code = unsafe {
            thread_set_exception_ports(
                helper.0,
                mask,
                exceptions.0,
                (EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES) as i32,
                ARM_THREAD_STATE64,
            )
        };
        if code != KERN_SUCCESS {
            return Err(mach_error(code, "Protecting the game call thread failed"));
        }
        Ok(Self {
            helper,
            exceptions,
            stack,
            _task: task,
            return_pc,
            pthread,
        })
    }

    fn pthread(task: &'a Task, return_pc: usize, idle_pc: usize) -> io::Result<Self> {
        let mut bootstrap = Self::bare(task, return_pc)?;
        let out = bootstrap.stack.address as usize;
        let result = bootstrap.call_args(
            pthread_create_from_mach_thread as *const () as usize,
            [out, 0, idle_pc, 0],
        )? as u32;
        if result != 0 {
            return Err(io::Error::other(format!(
                "Creating a game pthread failed ({result})."
            )));
        }
        let mut bytes = [0u8; 8];
        task.read(out, &mut bytes)?;
        let thread = usize::from_le_bytes(bytes);
        let port = find_idle_thread(task.port, idle_pc, bootstrap.helper.0)?;
        // From here the thread is terminated if anything fails.
        let helper = HelperThread(port);
        let code = unsafe { thread_suspend(helper.0) };
        if code != KERN_SUCCESS {
            return Err(mach_error(code, "Preparing the game pthread failed"));
        }
        let mut calls = Self::from_helper(
            task,
            helper,
            RemoteStack::allocate(task.port)?,
            return_pc,
            true,
        )?;
        let detached = calls.call(libc::pthread_detach as *const () as usize, thread, 0)? as u32;
        if detached != 0 {
            return Err(io::Error::other(format!(
                "Detaching the game pthread failed ({detached})."
            )));
        }
        Ok(calls)
    }

    fn guarded_pthread(
        task: &'a Task,
        session: &Session,
        return_pc: usize,
        idle_pc: usize,
    ) -> io::Result<Self> {
        let mut bootstrap = Self::bare(task, return_pc)?;
        let out = bootstrap.stack.address as usize;
        let result = match bootstrap.call_args(
            pthread_create_from_mach_thread as *const () as usize,
            [out, 0, idle_pc, 0],
        ) {
            Ok(result) => result as u32,
            Err(error) => {
                let error = isolated_error(task, session, error);
                std::mem::forget(bootstrap);
                return Err(error);
            }
        };
        if result != 0 {
            return Err(io::Error::other(format!(
                "Creating a game pthread failed ({result})."
            )));
        }
        let mut bytes = [0u8; 8];
        if let Err(error) = task.read(out, &mut bytes) {
            let error = isolated_error(task, session, error);
            std::mem::forget(bootstrap);
            return Err(error);
        }
        let thread = usize::from_le_bytes(bytes);
        let port = match find_idle_thread(task.port, idle_pc, bootstrap.helper.0) {
            Ok(port) => port,
            Err(error) => {
                let error = isolated_error(task, session, error);
                std::mem::forget(bootstrap);
                return Err(error);
            }
        };
        let helper = HelperThread(port);
        let code = unsafe { thread_suspend(helper.0) };
        if code != KERN_SUCCESS {
            let error = isolated_error(
                task,
                session,
                mach_error(code, "Preparing the game pthread failed"),
            );
            std::mem::forget(helper);
            std::mem::forget(bootstrap);
            return Err(error);
        }
        let stack = match RemoteStack::allocate(task.port) {
            Ok(stack) => stack,
            Err(error) => {
                let error = isolated_error(task, session, error);
                std::mem::forget(helper);
                std::mem::forget(bootstrap);
                return Err(error);
            }
        };
        let mut calls = match Self::from_helper(task, helper, stack, return_pc, true) {
            Ok(calls) => calls,
            Err(error) => {
                let error = isolated_error(task, session, error);
                std::mem::forget(bootstrap);
                return Err(error);
            }
        };
        match calls.call(libc::pthread_detach as *const () as usize, thread, 0) {
            Ok(0) => Ok(calls),
            result => {
                let error = match result {
                    Ok(code) => {
                        io::Error::other(format!("Detaching the game pthread failed ({code})."))
                    }
                    Err(error) => error,
                };
                let error = isolated_error(task, session, error);
                std::mem::forget(calls);
                std::mem::forget(bootstrap);
                Err(error)
            }
        }
    }

    pub(crate) fn thread_port(&self) -> mach_port_t {
        self.helper.0
    }

    fn exit_pthread(&mut self) -> io::Result<()> {
        self.start(libc::pthread_exit as *const () as usize, [0; 4])?;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut state = arm_thread_state64_t::new();
            let mut count = arm_thread_state64_t::count();
            let code = unsafe {
                thread_get_state(
                    self.helper.0,
                    ARM_THREAD_STATE64,
                    (&mut state as *mut arm_thread_state64_t).cast(),
                    &mut count,
                )
            };
            if code == KERN_TERMINATED || code == MACH_SEND_INVALID_DEST {
                return Ok(());
            }
            if code != KERN_SUCCESS {
                return Err(mach_error(code, "Checking game pthread exit failed"));
            }
            if self.exceptions.pending()? {
                return Err(io::Error::other("The game pthread faulted during exit."));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "The game pthread did not exit.",
                ));
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    pub(crate) fn finish_guarded(mut self, session: &Session) -> io::Result<()> {
        self.pthread = false;
        if let Err(error) = self.exit_pthread() {
            let error = isolated_error(self._task, session, error);
            std::mem::forget(self);
            return Err(error);
        }
        Ok(())
    }

    fn start(&mut self, function: usize, args: [usize; 4]) -> io::Result<()> {
        let mut state = arm_thread_state64_t::new();
        for (register, arg) in state.__x.iter_mut().zip(args) {
            *register = arg as u64;
        }
        state.__sp = self.stack.top as u64;
        state.__pc = function as u64;
        state.__lr = self.return_pc as u64;
        let code = unsafe {
            thread_set_state(
                self.helper.0,
                ARM_THREAD_STATE64,
                (&mut state as *mut arm_thread_state64_t).cast(),
                arm_thread_state64_t::count(),
            )
        };
        if code != KERN_SUCCESS {
            return Err(mach_error(code, "Preparing the game call failed"));
        }
        let code = unsafe { thread_resume(self.helper.0) };
        if code != KERN_SUCCESS {
            return Err(mach_error(code, "Starting the game call failed"));
        }
        Ok(())
    }

    /// Calls `function(arg0, arg1)` and returns `x0`.
    pub(crate) fn call(&mut self, function: usize, arg0: usize, arg1: usize) -> io::Result<usize> {
        self.call_args(function, [arg0, arg1, 0, 0])
    }

    fn call_args(&mut self, function: usize, args: [usize; 4]) -> io::Result<usize> {
        self.start(function, args)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut state = arm_thread_state64_t::new();
            let mut count = arm_thread_state64_t::count();
            let code = unsafe {
                thread_get_state(
                    self.helper.0,
                    ARM_THREAD_STATE64,
                    (&mut state as *mut arm_thread_state64_t).cast(),
                    &mut count,
                )
            };
            if self.exceptions.pending()? {
                return Err(io::Error::other(format!(
                    "The native game call {function:#x} faulted at {:#x}.",
                    state.__pc
                )));
            }
            if code == KERN_SUCCESS && state.__pc == self.return_pc as u64 {
                let code = unsafe { thread_suspend(self.helper.0) };
                if code != KERN_SUCCESS {
                    return Err(mach_error(code, "Stopping the completed game call failed"));
                }
                return Ok(state.__x[0] as usize);
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "The native game call timed out.",
                ));
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for RemoteCalls<'_> {
    fn drop(&mut self) {
        if !self.pthread {
            return;
        }
        // Let libpthread free the thread's own stack and TSD.
        let exited = self
            .start(libc::pthread_exit as *const () as usize, [0; 4])
            .is_ok()
            && {
                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    let mut state = arm_thread_state64_t::new();
                    let mut count = arm_thread_state64_t::count();
                    let code = unsafe {
                        thread_get_state(
                            self.helper.0,
                            ARM_THREAD_STATE64,
                            (&mut state as *mut arm_thread_state64_t).cast(),
                            &mut count,
                        )
                    };
                    if code != KERN_SUCCESS {
                        break true;
                    }
                    if Instant::now() >= deadline {
                        break false;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
            };
        if !exited {
            crate::diagnostic_log::event(
                "apply.rogue.thread_cleanup",
                format_args!("the game pthread did not exit; terminating it"),
            );
        }
    }
}

struct RemoteMutex<'a> {
    calls: RemoteCalls<'a>,
    mutex: usize,
    unlock: usize,
    locked: bool,
}

impl RemoteMutex<'_> {
    fn release(&mut self) -> io::Result<()> {
        if self.locked {
            let result = self.calls.call(self.unlock, self.mutex, 0)? as u32;
            if result != 0 {
                return Err(io::Error::other(format!(
                    "Unlocking the game mutex failed ({result})."
                )));
            }
            self.locked = false;
        }
        Ok(())
    }
}

impl Drop for RemoteMutex<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            crate::diagnostic_log::event("apply.rogue.unlock_failed", format_args!("{error}"));
        }
    }
}

impl RemoteStack {
    fn allocate(task: mach_port_t) -> io::Result<Self> {
        let size = 1024 * 1024;
        let mut address = 0;
        let code = unsafe { mach_vm_allocate(task, &mut address, size, VM_FLAGS_ANYWHERE) };
        if code != KERN_SUCCESS {
            return Err(mach_error(code, "Allocating the game call stack failed"));
        }
        Ok(Self {
            task,
            address,
            size,
            top: (address as usize + size as usize - 256) & !15,
        })
    }
}

impl Drop for RemoteStack {
    fn drop(&mut self) {
        unsafe { mach_vm_deallocate(self.task, self.address, self.size) };
    }
}

struct HelperThread(mach_port_t);

impl Drop for HelperThread {
    fn drop(&mut self) {
        unsafe {
            thread_terminate(self.0);
            mach_port_deallocate(mach_task_self(), self.0);
        }
    }
}

struct ExceptionPort(mach_port_t);

impl ExceptionPort {
    fn open() -> io::Result<Self> {
        let mut port = MACH_PORT_NULL;
        let code =
            unsafe { mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mut port) };
        if code != KERN_SUCCESS {
            return Err(mach_error(code, "Creating the game call port failed"));
        }
        let code = unsafe {
            mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND)
        };
        if code != KERN_SUCCESS {
            unsafe { mach_port_destroy(mach_task_self(), port) };
            return Err(mach_error(code, "Creating the game call port failed"));
        }
        Ok(Self(port))
    }

    fn pending(&self) -> io::Result<bool> {
        let mut message = [0u8; 1024];
        let result = unsafe {
            mach_msg(
                message.as_mut_ptr().cast::<mach_msg_header_t>(),
                MACH_RCV_MSG | MACH_RCV_TIMEOUT,
                0,
                message.len() as u32,
                self.0,
                0,
                MACH_PORT_NULL,
            )
        };
        if result == MACH_RCV_TIMED_OUT {
            Ok(false)
        } else if result == KERN_SUCCESS {
            unsafe { mach_msg_destroy(message.as_mut_ptr().cast()) };
            Ok(true)
        } else {
            Err(mach_error(result, "Waiting for the game call failed"))
        }
    }
}

impl Drop for ExceptionPort {
    fn drop(&mut self) {
        unsafe { mach_port_destroy(mach_task_self(), self.0) };
    }
}

/// Suspends every existing thread in one game task. Drop resumes those threads.
pub struct FrozenThreads<'a> {
    reader: &'a Reader,
    threads: Vec<mach_port_t>,
}

impl<'a> FrozenThreads<'a> {
    pub fn acquire(session: &Session, reader: &'a Reader) -> io::Result<Self> {
        Self::acquire_inner(session, reader, None)
    }

    pub(crate) fn acquire_excluding(
        session: &Session,
        reader: &'a Reader,
        excluded: &RemoteCalls<'_>,
    ) -> io::Result<Self> {
        Self::acquire_inner(session, reader, Some(excluded.thread_port()))
    }

    fn acquire_inner(
        session: &Session,
        reader: &'a Reader,
        excluded: Option<mach_port_t>,
    ) -> io::Result<Self> {
        if identity(session.pid, session.target)? != *session {
            return Err(io::Error::other("Game process identity changed."));
        }
        let mut suspended = Vec::new();
        loop {
            let threads = match list_thread_ports(reader.0.port) {
                Ok(threads) => threads,
                Err(error) => {
                    for held in suspended.drain(..) {
                        unsafe {
                            thread_resume(held);
                            mach_port_deallocate(mach_task_self(), held);
                        }
                    }
                    return Err(error);
                }
            };
            let mut discovered = false;
            let mut threads = threads;
            while let Some(thread) = threads.pop() {
                if excluded == Some(thread) || suspended.contains(&thread) {
                    unsafe { mach_port_deallocate(mach_task_self(), thread) };
                    continue;
                }
                let code = unsafe { thread_suspend(thread) };
                if code == KERN_TERMINATED || code == MACH_SEND_INVALID_DEST {
                    unsafe { mach_port_deallocate(mach_task_self(), thread) };
                    continue;
                }
                if code != KERN_SUCCESS {
                    for held in suspended.drain(..) {
                        unsafe {
                            thread_resume(held);
                            mach_port_deallocate(mach_task_self(), held);
                        }
                    }
                    unsafe { mach_port_deallocate(mach_task_self(), thread) };
                    for remaining in threads {
                        unsafe { mach_port_deallocate(mach_task_self(), remaining) };
                    }
                    return Err(mach_error(code, "Suspending game threads failed"));
                }
                suspended.push(thread);
                discovered = true;
            }
            if !discovered {
                break;
            }
        }
        Ok(Self {
            reader,
            threads: suspended,
        })
    }

    pub fn any_execution_addr(&self, predicate: impl Fn(usize) -> bool) -> io::Result<bool> {
        for &thread in &self.threads {
            let mut state = arm_thread_state64_t::new();
            let mut count = arm_thread_state64_t::count();
            let code = unsafe {
                thread_get_state(
                    thread,
                    ARM_THREAD_STATE64,
                    (&mut state as *mut arm_thread_state64_t).cast(),
                    &mut count,
                )
            };
            if code != KERN_SUCCESS {
                return Err(mach_error(
                    code,
                    "Reading suspended game thread state failed",
                ));
            }
            if predicate(state.__pc as usize) || predicate(state.__lr as usize) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl Drop for FrozenThreads<'_> {
    fn drop(&mut self) {
        let _ = self.reader;
        for thread in self.threads.drain(..) {
            unsafe {
                thread_resume(thread);
                mach_port_deallocate(mach_task_self(), thread);
            }
        }
    }
}

/// Finds the thread parked on `idle_pc` and releases every other thread port.
fn find_idle_thread(
    task: mach_port_t,
    idle_pc: usize,
    exclude: mach_port_t,
) -> io::Result<mach_port_t> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let mut found = None;
        for thread in list_thread_ports(task)? {
            let mut state = arm_thread_state64_t::new();
            let mut count = arm_thread_state64_t::count();
            let code = unsafe {
                thread_get_state(
                    thread,
                    ARM_THREAD_STATE64,
                    (&mut state as *mut arm_thread_state64_t).cast(),
                    &mut count,
                )
            };
            if found.is_none()
                && thread != exclude
                && code == KERN_SUCCESS
                && state.__pc as usize == idle_pc
            {
                found = Some(thread);
            } else {
                unsafe { mach_port_deallocate(mach_task_self(), thread) };
            }
        }
        if let Some(thread) = found {
            return Ok(thread);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "The game pthread did not start.",
            ));
        }
        thread::sleep(Duration::from_millis(2));
    }
}

fn list_thread_ports(task: mach_port_t) -> io::Result<Vec<mach_port_t>> {
    let mut threads = std::ptr::null_mut();
    let mut count: mach_msg_type_number_t = 0;
    let code = unsafe { task_threads(task, &mut threads, &mut count) };
    if code != KERN_SUCCESS {
        return Err(mach_error(code, "Listing game threads failed"));
    }
    let mut ports = Vec::with_capacity(count as usize);
    for index in 0..count as usize {
        ports.push(unsafe { *threads.add(index) });
    }
    let bytes = count as mach_vm_size_t * std::mem::size_of::<mach_port_t>() as mach_vm_size_t;
    unsafe { mach_vm_deallocate(mach_task_self(), threads as mach_vm_address_t, bytes) };
    Ok(ports)
}

/// Serializes stat writes per game session with an advisory file lock.
pub struct StatWriter {
    task: Task,
    _lock: fs::File,
}

fn writer_lock_path(session: &Session) -> io::Result<PathBuf> {
    use sha2::{Digest, Sha256};

    let identity_key = format!("{}_{}", session.pid, session.created);
    let digest = format!("{:x}", Sha256::digest(identity_key.as_bytes()));
    let directory = crate::settings::state_directory()?;
    fs::create_dir_all(&directory)?;
    Ok(directory.join(format!("RebornTrainer_{}.lock", &digest[..24])))
}

impl StatWriter {
    pub fn open(session: &Session) -> io::Result<Self> {
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(writer_lock_path(session)?)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                return Err(io::Error::other(
                    "Another trainer is currently applying stats to Reborn.",
                ));
            }
            Err(fs::TryLockError::Error(error)) => return Err(error),
        }
        Ok(Self {
            task: Task::open(session)?,
            _lock: lock,
        })
    }

    pub(crate) fn write_value(&self, address: usize, value: &[u8]) -> io::Result<()> {
        // The caller has revalidated this single mapped field and session.
        self.task.write(address, value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[unsafe(naked)]
    unsafe extern "C" fn trainer_remote_store() {
        std::arch::naked_asm!("str x0, [x1]", "ret")
    }

    #[unsafe(naked)]
    unsafe extern "C" fn trainer_remote_halt() {
        std::arch::naked_asm!("ret")
    }

    #[unsafe(naked)]
    unsafe extern "C" fn trainer_remote_idle() {
        std::arch::naked_asm!("2:", "b 2b")
    }

    #[unsafe(naked)]
    unsafe extern "C" fn trainer_remote_exit_idle() {
        std::arch::naked_asm!("2:", "b 2b")
    }

    unsafe extern "C" fn trainer_try_lock(mutex: usize) -> usize {
        usize::from(unsafe { libc::pthread_mutex_trylock(mutex as *mut _) } == 0)
    }

    #[test]
    fn inaccessible_thread_state_is_not_a_safe_guard_boundary() {
        let session = identity(std::process::id(), GameTarget::Reborn).unwrap();
        let reader = Reader::open(&session).unwrap();
        let frozen = FrozenThreads {
            reader: &reader,
            threads: vec![MACH_PORT_NULL],
        };
        assert!(frozen.any_execution_addr(|_| false).is_err());
    }

    #[test]
    fn guarded_pthread_exit_is_observed() {
        let session = identity(std::process::id(), GameTarget::Reborn).unwrap();
        let reader = Reader::open(&session).unwrap();
        let mut calls = RemoteCalls::pthread(
            &reader.0,
            trainer_remote_halt as *const () as usize,
            trainer_remote_exit_idle as *const () as usize,
        )
        .unwrap();
        calls.pthread = false;
        calls.exit_pthread().unwrap();
    }

    #[test]
    fn remote_mutex_is_held_by_one_pthread_and_released_after_errors() {
        let session = identity(std::process::id(), GameTarget::Reborn).unwrap();
        let reader = Reader::open(&session).unwrap();
        let mut mutex = std::mem::MaybeUninit::<libc::pthread_mutex_t>::uninit();
        unsafe {
            let mut attr = std::mem::MaybeUninit::uninit();
            assert_eq!(libc::pthread_mutexattr_init(attr.as_mut_ptr()), 0);
            assert_eq!(
                libc::pthread_mutexattr_settype(attr.as_mut_ptr(), libc::PTHREAD_MUTEX_ERRORCHECK),
                0
            );
            assert_eq!(
                libc::pthread_mutex_init(mutex.as_mut_ptr(), attr.as_ptr()),
                0
            );
            assert_eq!(libc::pthread_mutexattr_destroy(attr.as_mut_ptr()), 0);
        }
        let plan = RemoteMutexPlan {
            mutex: mutex.as_mut_ptr() as usize,
            try_lock: trainer_try_lock as *const () as usize,
            unlock: libc::pthread_mutex_unlock as *const () as usize,
            return_pc: trainer_remote_halt as *const () as usize,
            idle_pc: trainer_remote_idle as *const () as usize,
        };
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let mut slot = 0u64;
        let result: io::Result<()> = reader.with_remote_mutex(&plan, &cancel, |calls| {
            // The lock is held by the helper, so this thread cannot take it.
            assert_ne!(
                unsafe { libc::pthread_mutex_trylock(mutex.as_mut_ptr()) },
                0
            );
            let value = calls.call(
                trainer_remote_store as *const () as usize,
                0x72,
                &mut slot as *mut u64 as usize,
            )?;
            assert_eq!(value, 0x72);
            Err(io::Error::other("intentional work failure"))
        });
        assert_eq!(result.unwrap_err().to_string(), "intentional work failure");
        assert_eq!(slot, 0x72);
        unsafe {
            assert_eq!(libc::pthread_mutex_trylock(mutex.as_mut_ptr()), 0);
            assert_eq!(libc::pthread_mutex_unlock(mutex.as_mut_ptr()), 0);
            assert_eq!(libc::pthread_mutex_destroy(mutex.as_mut_ptr()), 0);
        }
    }

    #[test]
    fn writer_acquires_idle_lock_and_serializes_stat_writes() {
        use std::cell::UnsafeCell;

        let session = identity(std::process::id(), GameTarget::Reborn).unwrap();
        let writer = StatWriter::open(&session).unwrap();
        let competing_session = session.clone();
        assert!(
            std::thread::spawn(move || StatWriter::open(&competing_session).is_err())
                .join()
                .unwrap()
        );
        let values = UnsafeCell::new([17u32, 12]);
        let address = values.get() as usize;
        writer.write_value(address, &18u32.to_le_bytes()).unwrap();
        let mut bytes = [0; 8];
        Reader::open(&session)
            .unwrap()
            .read(address, &mut bytes)
            .unwrap();
        assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), 18);
        assert_eq!(u32::from_le_bytes(bytes[4..].try_into().unwrap()), 12);
        drop(writer);
        let writer = StatWriter::open(&session).unwrap();
        drop(writer);
        let _ = fs::remove_file(writer_lock_path(&session).unwrap());
    }

    #[test]
    fn own_module_base_is_a_mach_o_executable_and_has_stacks() {
        let session = identity(std::process::id(), GameTarget::Reborn).unwrap();
        let reader = Reader::open(&session).unwrap();
        let base = reader.module_base(&session).unwrap();
        let mut magic = [0u8; 4];
        reader.read(base, &mut magic).unwrap();
        assert_eq!(u32::from_le_bytes(magic), MH_MAGIC_64);
        let local = 0u64;
        let stacks = reader.stacks(&session).unwrap();
        let here = &local as *const u64 as usize;
        assert!(stacks.iter().any(|stack| stack.contains(&here)));
    }

    #[test]
    fn remote_call_runs_without_suspending_the_caller() {
        let session = identity(std::process::id(), GameTarget::Reborn).unwrap();
        let reader = Reader::open(&session).unwrap();
        let mut slot = 0u64;
        reader
            .remote_call(
                trainer_remote_store as *const () as usize,
                0x51,
                &mut slot as *mut u64 as usize,
                trainer_remote_halt as *const () as usize,
            )
            .unwrap();
        assert_eq!(slot, 0x51);
    }
}
