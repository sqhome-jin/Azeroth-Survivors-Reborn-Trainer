//! Diagnostics and verified resealing for the game's sticky integrity latch.

use std::io;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::process::{Reader, Session};
use serde::Serialize;

pub const BUILD_085: &str = "9bef919bebf6";
pub const BUILD_0810: &str = "ac671fe5e171";
pub const BUILD_0813: &str = "bb5a192735b3";
pub const BUILD_6E694918ECD1: &str = "6e694918ecd1";
pub const BUILD_5D717F80DF5F: &str = "5d717f80df5f";
pub const SHA256_5D717F80DF5F: &str =
    "5d717f80df5fd630f053991d03714badd7c0a35819774e5944b397edfb615889";
pub const BUILD_FC52CE1EC9F8: &str = "fc52ce1ec9f8";
pub const SHA256_FC52CE1EC9F8: &str =
    "fc52ce1ec9f80720a093a4debcc6f5cc2c061f7e8af43dbed1011de522cee417";
pub const BUILD_82B2B36BB44D: &str = "82b2b36bb44d";
pub const SHA256_82B2B36BB44D: &str =
    "82b2b36bb44d7fad4d6341dd9c4ad9f7103ddc61d56fc89c5034731aa9a25553";
pub const BUILD_EF6845C3703D: &str = "ef6845c3703d";
pub const SHA256_EF6845C3703D: &str =
    "ef6845c3703d2c424239f0064001bdde6f138c1467f193808ae2c4d9fc682d30";

pub const TAMPER_LATCH_RVA_5D717F80DF5F: usize = 0x0b4b_b1d4;
pub const GUARD_CHECK_RVA_5D717F80DF5F: usize = 0x068d_95bc;
pub const GUARD_HIDE_RVA_5D717F80DF5F: usize = 0x068d_8c74;
pub const GUARD_IDLE_RVA_5D717F80DF5F: usize = 0x0583_a298;
pub const SEAL_RVA_5D717F80DF5F: usize = 0x068d_9138;
pub const SEAL_RETURN_RVA_5D717F80DF5F: usize = 0x068d_9514;

const TAMPER_LATCH_RVA_085: usize = 0x0b5a_223c;
pub const GUARD_OFFSET_085: usize = 0x30;
pub const SEAL_RVA_085: usize = 0x063c_1378;
pub const SEAL_RETURN_RVA_085: usize = 0x063c_1458;
pub const SEAL_MODE_A_OFFSET_085: usize = 0x1710;
pub const RUN_OFFSET_085: usize = 0x1768;

const TAMPER_LATCH_RVA_0810: usize = 0x0b8e_a67c;
pub const GUARD_OFFSET_0810: usize = 0x5600;
pub const SEAL_RVA_0810: usize = 0x0680_28dc;
pub const SEAL_RETURN_RVA_0810: usize = 0x0680_29d4;
pub const RUN_OFFSET_0810: usize = 0x90;

const TAMPER_LATCH_RVA_0813: usize = 0x0b05_e7cc;
pub const GUARD_OFFSET_0813: usize = 0x59c0;
pub const SEAL_RVA_0813: usize = 0x0676_f054;
pub const SEAL_RETURN_RVA_0813: usize = 0x0676_f150;
pub const RUN_OFFSET_0813: usize = 0x228;

pub const SEAL_DISABLED_MODE: u64 = 2;
pub const SEAL_RETURN_INSTRUCTION: u32 = 0xd65f_03c0;

const GUARD_TWIN_ARMED_OFFSET_085: usize = 0x88;
const GUARD_TWIN_VEC_OFFSET_085: usize = 0x98;
const GUARD_TWIN_MIRROR_OFFSET_085: usize = 0x10d0;
const GUARD_TWIN_SELECTED_OFFSET_085: usize = 0x16d8;

const GUARD_TWIN_ARMED_OFFSET_0810: usize = 0x90;
const GUARD_TWIN_VEC_OFFSET_0810: usize = 0xa0;
const GUARD_TWIN_MIRROR_OFFSET_0810: usize = 0x1230;
const GUARD_TWIN_SELECTED_OFFSET_0810: usize = 0x18f8;

const GUARD_TWIN_ARMED_OFFSET_0813: usize = 0x90;
const GUARD_TWIN_VEC_OFFSET_0813: usize = 0xa0;
const GUARD_TWIN_MIRROR_OFFSET_0813: usize = 0x1408;
const GUARD_TWIN_SELECTED_OFFSET_0813: usize = 0x1ad0;

const POLL_INTERVAL: Duration = Duration::from_millis(50);
pub const OBSERVATION_WINDOW: Duration = Duration::from_secs(3);

const FIELD_NAMES: [&str; 17] = [
    "config",
    "health",
    "max_health",
    "level",
    "xp",
    "next_xp",
    "gold",
    "rerolls",
    "rerolls_bought",
    "banishes",
    "pending_levels",
    "talent_points",
    "stats",
    "kit",
    "checks",
    "twin",
    "event_currency",
];

const REWARD_BLOCKING_MASK: u32 = 0x1_b0c5;

/// How the simulation `Session` container encodes its disabled/idle mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionMode {
    /// 0.8.5: single `u64` at `Session + offset`, disabled when equal to `2`.
    WordAt { offset: usize },
    /// 0.8.10+: `(u64, u64)` at `Session + offset`, disabled when equal to `(2, 0)`.
    PairAt { offset: usize },
}

/// Verified addresses and struct offsets for resealing `Guard` around stat writes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntegrityPlan {
    pub tamper_latch_rva: usize,
    pub seal_rva: usize,
    pub seal_return_rva: usize,
    pub session_guard_offset: usize,
    pub session_run_offset: usize,
    pub session_mode: SessionMode,
    pub twin_armed_offset: usize,
    pub twin_vec_offset: usize,
    pub twin_mirror_offset: usize,
    pub twin_selected_offset: usize,
    pub player_identity_offset: Option<usize>,
    pub(crate) masked_key_rva: Option<usize>,
    pub(crate) lifecycle: Option<LifecycleRvas>,
    pub critical_ranges: Vec<Range<usize>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LifecycleRvas {
    pub check_rva: usize,
    pub hide_rva: usize,
    pub idle_rva: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GuardLifecycle {
    pub check_rva: usize,
    pub hide_rva: usize,
    pub idle_rva: usize,
    pub code_ranges: Vec<Range<usize>>,
}

pub(crate) fn guard_lifecycle(build: &str) -> Option<GuardLifecycle> {
    for_build(build).lifecycle()
}

pub(crate) fn plan_ef6845c3703d() -> IntegrityPlan {
    IntegrityPlan {
        tamper_latch_rva: 0x0923_a0e0,
        seal_rva: 0x0579_936c,
        seal_return_rva: 0x0579_9758,
        session_guard_offset: 0x69c0,
        session_run_offset: 0xa0,
        session_mode: SessionMode::PairAt { offset: 0 },
        twin_armed_offset: 0xa8,
        twin_vec_offset: 0xb8,
        twin_mirror_offset: 0x1a08,
        twin_selected_offset: 0x2280,
        player_identity_offset: Some(0x108),
        masked_key_rva: Some(0x0922_7d60),
        lifecycle: Some(LifecycleRvas {
            check_rva: 0x0579_9800,
            hide_rva: 0x0579_8ea4,
            idle_rva: 0x050d_10b4,
        }),
        critical_ranges: vec![
            0x04e9_b180..0x04e9_b23c,
            0x04e9_b264..0x04e9_b5a0,
            0x0579_1e68..0x0579_1f98,
            0x0579_3514..0x0579_c000,
            0x057c_8200..0x057c_9000,
        ],
    }
}

pub(crate) fn plan_82b2b36bb44d() -> IntegrityPlan {
    IntegrityPlan {
        tamper_latch_rva: 0x0919_a060,
        seal_rva: 0x0581_632c,
        seal_return_rva: 0x0581_6724,
        session_guard_offset: 0x69c0,
        session_run_offset: 0xa0,
        session_mode: SessionMode::PairAt { offset: 0 },
        twin_armed_offset: 0xa8,
        twin_vec_offset: 0xb8,
        twin_mirror_offset: 0x1a08,
        twin_selected_offset: 0x2280,
        player_identity_offset: Some(0x108),
        masked_key_rva: Some(0x0918_7840),
        lifecycle: Some(LifecycleRvas {
            check_rva: 0x0581_67cc,
            hide_rva: 0x0581_5e6c,
            idle_rva: 0x04ff_6390,
        }),
        critical_ranges: vec![
            0x04e7_8720..0x04e7_87e8,
            0x04e7_880c..0x04e7_8b00,
            0x0581_57ec..0x0581_7000,
        ],
    }
}

pub(crate) fn plan_fc52ce1ec9f8() -> IntegrityPlan {
    IntegrityPlan {
        tamper_latch_rva: 0x0b56_b290,
        seal_rva: 0x06a7_7848,
        seal_return_rva: 0x06a7_7c24,
        session_guard_offset: 0x6960,
        session_run_offset: 0xa0,
        session_mode: SessionMode::PairAt { offset: 0 },
        twin_armed_offset: 0xa0,
        twin_vec_offset: 0xb0,
        twin_mirror_offset: 0x19e0,
        twin_selected_offset: 0x2258,
        player_identity_offset: Some(0x108),
        masked_key_rva: Some(0x0b55_8450),
        lifecycle: Some(LifecycleRvas {
            check_rva: 0x06a7_7ccc,
            hide_rva: 0x06a7_7384,
            idle_rva: 0x0583_9824,
        }),
        critical_ranges: vec![
            0x050f_0d8c..0x050f_0f40,
            0x0583_93d8..0x0583_9880,
            0x062a_3f78..0x062a_5b1c,
            0x0674_ca60..0x0674_d05c,
            0x067c_70f0..0x067c_71f8,
            0x068c_dbb0..0x068c_dce8,
            0x0691_190c..0x0691_19c8,
            0x06a2_6dd4..0x06a2_6e44,
            0x06a5_b0f0..0x06a5_b288,
            0x06a5_ddac..0x06a5_e430,
            0x06a7_7384..0x06a7_8524,
            0x06a7_8948..0x06a7_8cd0,
            0x06a7_de54..0x06a7_e02c,
            0x06a8_286c..0x06a8_5038,
            0x06a8_b3a8..0x06a8_b590,
            0x06a9_0d1c..0x06a9_0e60,
            0x0713_26b4..0x0713_26f0,
            0x0714_3830..0x0714_3848,
            0x0716_aecc..0x0716_aee4,
            0x0716_aee4..0x0716_aef8,
            0x0738_ed8c..0x0738_edc4,
            0x0738_eefc..0x0738_ef24,
            0x0742_404c..0x0742_407c,
            0x0742_411c..0x0742_4154,
            0x0743_f6ec..0x0743_f784,
            0x0744_03f0..0x0744_0458,
            0x0744_1428..0x0744_14d8,
            0x0745_aee8..0x0745_af98,
            0x0745_b170..0x0745_b1dc,
        ],
    }
}

pub(crate) fn plan_5d717f80df5f() -> IntegrityPlan {
    IntegrityPlan {
        tamper_latch_rva: TAMPER_LATCH_RVA_5D717F80DF5F,
        seal_rva: SEAL_RVA_5D717F80DF5F,
        seal_return_rva: SEAL_RETURN_RVA_5D717F80DF5F,
        session_guard_offset: 0x68c0,
        session_run_offset: 0x1c8,
        session_mode: SessionMode::PairAt { offset: 0 },
        twin_armed_offset: 0xa0,
        twin_vec_offset: 0xb0,
        twin_mirror_offset: 0x1520,
        twin_selected_offset: 0x2218,
        player_identity_offset: Some(0xf0),
        masked_key_rva: Some(0x0b4a_7480),
        lifecycle: Some(LifecycleRvas {
            check_rva: GUARD_CHECK_RVA_5D717F80DF5F,
            hide_rva: GUARD_HIDE_RVA_5D717F80DF5F,
            idle_rva: GUARD_IDLE_RVA_5D717F80DF5F,
        }),
        critical_ranges: vec![
            0x050f_15c8..0x050f_177c,
            0x0583_9e4c..0x0583_a2f4,
            0x0628_c418..0x0628_c4e0,
            0x0628_c504..0x0628_dfbc,
            0x0672_47c0..0x0672_4dbc,
            0x0679_d1dc..0x0679_d2e4,
            0x0687_2e18..0x0687_2e88,
            0x068d_7658..0x068d_77f0,
            0x068d_8508..0x068d_8b90,
            0x068d_8c74..0x068d_a19c,
            0x068e_cc14..0x068e_e600,
            0x068f_3dcc..0x068f_3fb4,
            0x0692_6658..0x0692_6790,
            0x06a5_86b4..0x06a6_54cc,
            0x06a6_8668..0x06a6_8840,
            0x06bd_022c..0x06bd_0374,
            0x070e_2f34..0x070e_2f70,
            0x070f_3fc8..0x070f_3fe4,
            0x070f_40b0..0x070f_40c8,
            0x070f_416c..0x070f_4180,
            0x0711_b764..0x0711_b778,
            0x0734_0864..0x0734_089c,
            0x0734_09d4..0x0734_09fc,
            0x073e_a7b8..0x073e_a850,
            0x073e_ac28..0x073e_ac90,
            0x073e_bd30..0x073e_bde0,
            0x073e_c4bc..0x073e_c51c,
            0x073e_c608..0x073e_c640,
            0x0740_ab60..0x0740_ac10,
            0x0740_ade8..0x0740_ae54,
        ],
    }
}

#[derive(Clone, Copy)]
pub(crate) struct LiveRunLayout {
    pub session_guard_offset: usize,
    pub session_run_offset: usize,
    pub session_mode: SessionMode,
    pub twin_armed_offset: usize,
    pub twin_vec_offset: usize,
    pub twin_mirror_offset: usize,
    pub twin_selected_offset: usize,
    pub player_identity_offset: Option<usize>,
}

impl From<&IntegrityPlan> for LiveRunLayout {
    fn from(plan: &IntegrityPlan) -> Self {
        Self {
            session_guard_offset: plan.session_guard_offset,
            session_run_offset: plan.session_run_offset,
            session_mode: plan.session_mode,
            twin_armed_offset: plan.twin_armed_offset,
            twin_vec_offset: plan.twin_vec_offset,
            twin_mirror_offset: plan.twin_mirror_offset,
            twin_selected_offset: plan.twin_selected_offset,
            player_identity_offset: plan.player_identity_offset,
        }
    }
}

/// Classification of a game binary's tamper-guard behavior.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GuardSupport {
    /// Legacy builds (< 0.8.5) with no sticky tamper latch in `__text`.
    Absent,
    /// Builds with a verified `Guard::seal` + `Session` reseal plan.
    Reseal(IntegrityPlan),
    /// Builds requiring check, write, seal, and hide as one transaction.
    Lifecycle(IntegrityPlan),
    /// Fail-closed: `__text` contains a sticky tamper latch, but `Guard::seal`
    /// or `Session` offsets were not proven. Never perform unsealed writes.
    UnsupportedLatch { tamper_latch_rva: usize },
}

impl GuardSupport {
    pub fn supports_reseal(&self) -> bool {
        matches!(self, Self::Reseal(_) | Self::Lifecycle(_))
    }

    pub fn reseal_plan(&self) -> Option<&IntegrityPlan> {
        match self {
            Self::Reseal(plan) => Some(plan),
            Self::Absent | Self::Lifecycle(_) | Self::UnsupportedLatch { .. } => None,
        }
    }

    pub fn tamper_latch_rva(&self) -> Option<usize> {
        match self {
            Self::Absent => None,
            Self::Reseal(plan) | Self::Lifecycle(plan) => Some(plan.tamper_latch_rva),
            Self::UnsupportedLatch { tamper_latch_rva } => Some(*tamper_latch_rva),
        }
    }

    pub(crate) fn lifecycle(&self) -> Option<GuardLifecycle> {
        let plan = match self {
            Self::Lifecycle(plan) => plan,
            Self::Absent | Self::Reseal(_) | Self::UnsupportedLatch { .. } => return None,
        };
        let lifecycle = plan.lifecycle?;
        Some(GuardLifecycle {
            check_rva: lifecycle.check_rva,
            hide_rva: lifecycle.hide_rva,
            idle_rva: lifecycle.idle_rva,
            code_ranges: plan.critical_ranges.clone(),
        })
    }

    pub(crate) fn masked_key_rva(&self) -> Option<usize> {
        match self {
            Self::Reseal(plan) | Self::Lifecycle(plan) => plan.masked_key_rva,
            Self::Absent | Self::UnsupportedLatch { .. } => None,
        }
    }
}

pub fn plan_085() -> IntegrityPlan {
    IntegrityPlan {
        tamper_latch_rva: TAMPER_LATCH_RVA_085,
        seal_rva: SEAL_RVA_085,
        seal_return_rva: SEAL_RETURN_RVA_085,
        session_guard_offset: GUARD_OFFSET_085,
        session_run_offset: RUN_OFFSET_085,
        session_mode: SessionMode::WordAt {
            offset: SEAL_MODE_A_OFFSET_085,
        },
        twin_armed_offset: GUARD_TWIN_ARMED_OFFSET_085,
        twin_vec_offset: GUARD_TWIN_VEC_OFFSET_085,
        twin_mirror_offset: GUARD_TWIN_MIRROR_OFFSET_085,
        twin_selected_offset: GUARD_TWIN_SELECTED_OFFSET_085,
        player_identity_offset: Some(0x108),
        masked_key_rva: None,
        lifecycle: None,
        critical_ranges: vec![
            0x063c_0da4..0x063e_2a00,
            0x05f5_596c..0x05f5_59d0,
            0x05f5_5c10..0x05f5_5c38,
            0x05f7_9064..0x05f7_90f4,
        ],
    }
}

pub fn plan_0810() -> IntegrityPlan {
    IntegrityPlan {
        tamper_latch_rva: TAMPER_LATCH_RVA_0810,
        seal_rva: SEAL_RVA_0810,
        seal_return_rva: SEAL_RETURN_RVA_0810,
        session_guard_offset: GUARD_OFFSET_0810,
        session_run_offset: RUN_OFFSET_0810,
        session_mode: SessionMode::PairAt { offset: 0 },
        twin_armed_offset: GUARD_TWIN_ARMED_OFFSET_0810,
        twin_vec_offset: GUARD_TWIN_VEC_OFFSET_0810,
        twin_mirror_offset: GUARD_TWIN_MIRROR_OFFSET_0810,
        twin_selected_offset: GUARD_TWIN_SELECTED_OFFSET_0810,
        player_identity_offset: Some(0xf0),
        masked_key_rva: None,
        lifecycle: None,
        critical_ranges: vec![
            0x0680_0f68..0x0681_2000,
            0x0509_bfb0..0x0509_c2b0,
            0x0606_e8dc..0x0606_e964,
            0x0606_eba8..0x0606_ebe8,
            0x0609_53c4..0x0609_5478,
        ],
    }
}

pub fn plan_0813() -> IntegrityPlan {
    IntegrityPlan {
        tamper_latch_rva: TAMPER_LATCH_RVA_0813,
        seal_rva: SEAL_RVA_0813,
        seal_return_rva: SEAL_RETURN_RVA_0813,
        session_guard_offset: GUARD_OFFSET_0813,
        session_run_offset: RUN_OFFSET_0813,
        session_mode: SessionMode::PairAt { offset: 0 },
        twin_armed_offset: GUARD_TWIN_ARMED_OFFSET_0813,
        twin_vec_offset: GUARD_TWIN_VEC_OFFSET_0813,
        twin_mirror_offset: GUARD_TWIN_MIRROR_OFFSET_0813,
        twin_selected_offset: GUARD_TWIN_SELECTED_OFFSET_0813,
        player_identity_offset: Some(0xf0),
        masked_key_rva: None,
        lifecycle: None,
        critical_ranges: vec![
            0x0676_e5a4..0x0677_c808,
            0x050c_71bc..0x050c_74bc,
            0x060e_7aac..0x060e_7b0c,
            0x060e_7ae0..0x060e_7b40,
            0x0610_e16c..0x0610_e1cc,
            0x0610_e1a0..0x0610_e200,
            0x060e_7d6c..0x060e_7dcc,
            0x0610_e1ec..0x0610_e24c,
        ],
    }
}

pub fn for_build(build: &str) -> GuardSupport {
    match build {
        BUILD_085 => GuardSupport::Reseal(plan_085()),
        BUILD_0810 => GuardSupport::Reseal(plan_0810()),
        BUILD_0813 => GuardSupport::Reseal(plan_0813()),
        BUILD_6E694918ECD1 => GuardSupport::Reseal(plan_6e694918ecd1()),
        BUILD_5D717F80DF5F => GuardSupport::Lifecycle(plan_5d717f80df5f()),
        BUILD_FC52CE1EC9F8 => GuardSupport::Lifecycle(plan_fc52ce1ec9f8()),
        BUILD_82B2B36BB44D => GuardSupport::Lifecycle(plan_82b2b36bb44d()),
        BUILD_EF6845C3703D => GuardSupport::Lifecycle(plan_ef6845c3703d()),
        _ => GuardSupport::Absent,
    }
}

// This build's seal includes history capture before compute_integrity, and its
// check is called through a wrapper. The legacy dynamic scan cannot prove it.
pub fn plan_6e694918ecd1() -> IntegrityPlan {
    IntegrityPlan {
        tamper_latch_rva: 0x0b41_f238,
        seal_rva: 0x06b2_2d50,
        seal_return_rva: 0x06b2_3128,
        session_guard_offset: 0x68d0,
        session_run_offset: 0xa0,
        session_mode: SessionMode::PairAt { offset: 0 },
        twin_armed_offset: 0xa0,
        twin_vec_offset: 0xb0,
        twin_mirror_offset: 0x1530,
        twin_selected_offset: 0x2228,
        player_identity_offset: Some(0xf0),
        masked_key_rva: Some(0x0b40_cfa0),
        lifecycle: None,
        critical_ranges: vec![
            0x06b2_0798..0x06b3_cbe0,
            0x0624_2450..0x0624_3fd4,
            0x0004_01e4..0x0004_0398,
            0x050f_47c8..0x050f_497c,
            0x066d_3e00..0x066d_43fc,
            0x0671_545c..0x0671_55a8,
            0x0674_a40c..0x0674_a514,
            0x0676_14c8..0x0676_184c,
            0x0683_a9b8..0x0683_aaf0,
            0x0694_76b8..0x0694_7890,
            0x06a7_95b4..0x06a7_96a0,
            0x06ab_5864..0x06ab_59ac,
            0x06ab_e6e0..0x06ab_e750,
            0x070c_5f64..0x070c_5f78,
        ],
    }
}

/// Analyzes the Mach-O `__TEXT,__text` section to locate the sticky tamper latch,
/// `Guard::seal`, `Guard::check`, and `Session` offsets dynamically, falling back
/// to verified build presets or failing closed when an unknown tamper latch exists.
pub fn analyze_mach_o(
    build: &str,
    text_rva: usize,
    text: &[u8],
    array: [usize; 4],
) -> GuardSupport {
    if matches!(
        build,
        BUILD_5D717F80DF5F | BUILD_FC52CE1EC9F8 | BUILD_82B2B36BB44D | BUILD_EF6845C3703D
    ) {
        return for_build(build);
    }
    let Some((ldset_index, tamper_latch_rva)) = find_tamper_latch(text_rva, text) else {
        return for_build(build);
    };
    if let Some(decoded) =
        decode_guard_from_text(text_rva, text, array, ldset_index, tamper_latch_rva)
    {
        return if decoded.lifecycle.is_some() {
            GuardSupport::Lifecycle(decoded)
        } else {
            GuardSupport::Reseal(decoded)
        };
    }
    match for_build(build) {
        GuardSupport::Reseal(preset) => GuardSupport::Reseal(preset),
        GuardSupport::Lifecycle(preset) => GuardSupport::Lifecycle(preset),
        GuardSupport::Absent | GuardSupport::UnsupportedLatch { .. } => {
            GuardSupport::UnsupportedLatch { tamper_latch_rva }
        }
    }
}

fn word_at(text: &[u8], index: usize) -> Option<u32> {
    let offset = index.checked_mul(4)?;
    let bytes = text.get(offset..offset + 4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// `movz wD, #imm16` with no shift.
fn movz_unshifted(word: u32, register: u8) -> Option<usize> {
    if word & 0xffe0_001f == 0x5280_0000 | u32::from(register) {
        Some(((word >> 5) & 0xffff) as usize)
    } else {
        None
    }
}

/// `str qt, [x19, xm]` with `LSL` and a zero shift. Returns `xm`.
fn str_q_x19_register(word: u32) -> Option<u8> {
    if word & 0xffe0_0c00 == 0x3ca0_0800
        && ((word >> 5) & 31) == 19
        && ((word >> 13) & 7) == 0b011
        && ((word >> 12) & 1) == 0
    {
        Some(((word >> 16) & 31) as u8)
    } else {
        None
    }
}

fn decode_bl(rva: usize, word: u32) -> Option<usize> {
    if word & 0xfc00_0000 != 0x9400_0000 {
        return None;
    }
    let mut imm26 = (word & 0x03ff_ffff) as isize;
    if imm26 & (1 << 25) != 0 {
        imm26 -= 1 << 26;
    }
    rva.checked_add_signed(imm26 * 4)
}

fn decode_adrp(rva: usize, word: u32) -> Option<(u8, usize)> {
    if word & 0x9f00_0000 != 0x9000_0000 {
        return None;
    }
    let rd = (word & 31) as u8;
    let immlo = ((word >> 29) & 3) as isize;
    let immhi = ((word >> 5) & 0x7ffff) as isize;
    let mut imm = (immhi << 2) | immlo;
    if imm & (1 << 20) != 0 {
        imm -= 1 << 21;
    }
    let page = (rva & !0xfff).checked_add_signed(imm * 4096)?;
    Some((rd, page))
}

fn decode_masked_key_rva(text_rva: usize, text: &[u8], function: usize) -> Option<usize> {
    let start = (function.checked_sub(text_rva)?) / 4;
    for idx in start..(start + 64).min(text.len() / 4) {
        let rva = text_rva + idx * 4;
        let Some((register, page)) = decode_adrp(rva, word_at(text, idx)?) else {
            continue;
        };
        for lookahead in 1..=4 {
            let Some(word) = word_at(text, idx + lookahead) else {
                break;
            };
            if word & 0xffc0_03e0 == (0x3dc0_0000 | ((register as u32) << 5)) && word & 31 == 0 {
                let offset = ((word >> 10) & 0xfff) as usize * 16;
                return page.checked_add(offset);
            }
        }
    }
    None
}

fn find_idle_loop(text_rva: usize, text: &[u8]) -> Option<usize> {
    text.chunks_exact(4)
        .enumerate()
        .find(|(_, bytes)| *bytes == 0x1400_0000u32.to_le_bytes())
        .map(|(index, _)| text_rva + index * 4)
}

fn find_tamper_latch(text_rva: usize, text: &[u8]) -> Option<(usize, usize)> {
    let mut matches = Vec::new();
    for (index, chunk) in text.chunks_exact(4).enumerate() {
        if chunk[3] != 0xb8 {
            continue;
        }
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        // `ldset w0, wRt, [xRn]` (atomic bitwise OR into the 32-bit sticky latch).
        if word & 0xffe0_fc00 != 0xb820_3000 {
            continue;
        }
        let base_reg = ((word >> 5) & 31) as u8;
        let mut add_imm = None;
        let mut page_rva = None;
        for back in 1..=6 {
            let Some(prev_idx) = index.checked_sub(back) else {
                break;
            };
            let prev = word_at(text, prev_idx)?;
            let prev_rva = text_rva + prev_idx * 4;
            if add_imm.is_none()
                && prev & 0xffc0_0000 == 0x9100_0000
                && (prev & 31) as u8 == base_reg
                && ((prev >> 5) & 31) as u8 == base_reg
            {
                add_imm = Some(((prev >> 10) & 0xfff) as usize);
                continue;
            }
            if let Some((rd, page)) = decode_adrp(prev_rva, prev)
                && rd == base_reg
            {
                page_rva = Some(page);
                break;
            }
        }
        if let (Some(page), Some(imm)) = (page_rva, add_imm) {
            matches.push((index, page + imm));
        }
    }
    (matches.len() == 1).then(|| matches[0])
}

fn decode_inline_lifecycle(
    text_rva: usize,
    text: &[u8],
    ldset_rva: usize,
    bl_calls: &[(usize, usize, usize)],
) -> Option<InlineLifecycle> {
    let mut candidates = Vec::new();
    let mut targets: Vec<usize> = bl_calls
        .iter()
        .map(|(_, _, target)| *target)
        .filter(|target| (ldset_rva.saturating_sub(0x2000)..=ldset_rva).contains(target))
        .collect();
    targets.sort_unstable();
    targets.dedup();

    for target in targets {
        let sites: Vec<_> = bl_calls
            .iter()
            .filter_map(|(_, site, callee)| (*callee == target).then_some(*site))
            .collect();
        let mut layout = None;
        let mut valid_sites = Vec::new();
        for site in sites {
            let offsets = decode_session_offsets(text_rva, text, &[site]);
            let mode =
                offsets.and_then(|(_, run)| decode_session_mode(text_rva, text, &[site], run));
            let Some((offsets, mode)) = offsets.zip(mode) else {
                continue;
            };
            if !(0x100..0x10000).contains(&offsets.0) || offsets.1 > 0x1000 {
                continue;
            }
            if layout.is_some_and(|existing| existing != (offsets, mode)) {
                layout = None;
                valid_sites.clear();
                break;
            }
            layout = Some((offsets, mode));
            valid_sites.push(site);
        }
        if let Some(layout) = layout
            && !valid_sites.is_empty()
        {
            candidates.push((target, valid_sites, layout));
        }
    }

    let check_index = candidates
        .iter()
        .position(|(target, _, _)| (*target..target.saturating_add(0x1000)).contains(&ldset_rva))?;
    let check_layout = candidates[check_index].2;
    let group: Vec<_> = candidates
        .into_iter()
        .filter(|(_, _, layout)| *layout == check_layout)
        .map(|(target, sites, _)| (target, sites))
        .collect();
    if group.len() < 3 {
        return None;
    }
    let check = group
        .iter()
        .filter(|(target, _)| (*target..target.saturating_add(0x1000)).contains(&ldset_rva))
        .max_by_key(|(target, _)| *target)?;
    Some(InlineLifecycle {
        check_rva: check.0,
        check_sites: check.1.clone(),
        targets: group,
    })
}

struct InlineLifecycle {
    check_rva: usize,
    check_sites: Vec<usize>,
    targets: Vec<(usize, Vec<usize>)>,
}

fn decode_guard_from_text(
    text_rva: usize,
    text: &[u8],
    array: [usize; 4],
    ldset_index: usize,
    tamper_latch_rva: usize,
) -> Option<IntegrityPlan> {
    let word_count = text.len() / 4;
    let text_end_rva = text_rva + word_count * 4;
    let ldset_rva = text_rva + ldset_index * 4;

    // Collect every `bl` instruction `(call_idx, call_rva, target_rva)` in a single pass
    // so subsequent cross-reference lookups never rescan the full `__text` section.
    let mut bl_calls = Vec::new();
    for (idx, chunk) in text.chunks_exact(4).enumerate() {
        if chunk[3] & 0xfc != 0x94 {
            continue;
        }
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let rva = text_rva + idx * 4;
        if let Some(target) = decode_bl(rva, word) {
            bl_calls.push((idx, rva, target));
        }
    }

    // 1. Locate `mark_tampered` entry and `Guard::check` via `bl check; cbz w0, +8; bl mark_tampered`.
    let mark_window = ldset_rva.saturating_sub(0x30)..=ldset_rva;
    let mut mark_rva = None;
    let mut check_rva = None;
    let mut check_call_sites = Vec::new();
    for &(idx, rva, target) in &bl_calls {
        if idx < 2 || !mark_window.contains(&target) {
            continue;
        }
        // `cbz w0, +8` (`0x3400_0040`) preceded by `bl check_rva`.
        if word_at(text, idx - 1)? != 0x3400_0040 {
            continue;
        }
        let call_rva = rva - 8;
        let candidate_check = decode_bl(call_rva, word_at(text, idx - 2)?)?;
        if let Some(existing) = mark_rva
            && existing != target
        {
            return None;
        }
        if let Some(existing) = check_rva
            && existing != candidate_check
        {
            return None;
        }
        mark_rva = Some(target);
        check_rva = Some(candidate_check);
        check_call_sites.push(call_rva);
    }
    let mut inline_targets = None;
    let check_rva = if let Some(check_rva) = check_rva {
        check_rva
    } else {
        let inline = decode_inline_lifecycle(text_rva, text, ldset_rva, &bl_calls)?;
        let check_rva = inline.check_rva;
        inline_targets = Some(inline.targets);
        check_call_sites = inline.check_sites;
        check_rva
    };
    if check_call_sites.is_empty() || check_rva < text_rva || check_rva >= text_end_rva {
        return None;
    }

    // 2. Locate `compute_integrity`, which is called from both `Guard::check`
    // and `Guard::seal`. Newer builds call it twice from check.
    let check_start_idx = (check_rva - text_rva) / 4;
    let mut compute_integrity_rva = None;
    for &(_, rva, target) in &bl_calls {
        if !(check_rva..check_rva + 0x1000).contains(&rva)
            || !(text_rva..text_end_rva).contains(&target)
            || (inline_targets.is_some()
                && !(ldset_rva.saturating_sub(0x2000)..=ldset_rva).contains(&target))
        {
            continue;
        }
        let check_calls = bl_calls
            .iter()
            .filter(|(_, site, callee)| {
                *callee == target && (check_rva..check_rva + 0x1000).contains(site)
            })
            .count();
        let outside_lifecycle_calls = bl_calls
            .iter()
            .filter(|(_, site, callee)| {
                *callee == target
                    && !(check_rva..check_rva + 0x1000).contains(site)
                    && inline_targets.as_ref().is_none_or(|targets| {
                        targets.iter().any(|(entry, _)| {
                            *entry != check_rva
                                && (*entry..entry.saturating_add(0x1000)).contains(site)
                        })
                    })
            })
            .count();
        if check_calls >= 2 && outside_lifecycle_calls == 1 {
            if compute_integrity_rva.is_some_and(|existing| existing != target) {
                return None;
            }
            compute_integrity_rva = Some(target);
        }
    }
    if compute_integrity_rva.is_none() {
        for idx in check_start_idx..(check_start_idx + 32).min(word_count) {
            let rva = text_rva + idx * 4;
            if let Some(target) = decode_bl(rva, word_at(text, idx)?)
                && (text_rva..text_end_rva).contains(&target)
            {
                compute_integrity_rva = Some(target);
                break;
            }
        }
    }
    let compute_integrity_rva = compute_integrity_rva?;

    // 3. `compute_integrity` has two callers: `Guard::check` and `Guard::seal`.
    let mut seal_compute_call = None;
    for &(_, rva, target) in &bl_calls {
        if target == compute_integrity_rva && !(check_rva..check_rva + 0x1000).contains(&rva) {
            if seal_compute_call.is_some() {
                return None;
            }
            seal_compute_call = Some(rva);
        }
    }
    let seal_compute_call = seal_compute_call?;

    // 4. Find `Guard::seal` entry and its `bl` call sites in `Session`.
    let mut seal_rva = None;
    let mut seal_call_sites = Vec::new();
    if let Some(targets) = &inline_targets {
        if let Some((target, sites)) = targets
            .iter()
            .filter(|(target, _)| {
                (*target..target.saturating_add(0x1000)).contains(&seal_compute_call)
            })
            .max_by_key(|(target, _)| *target)
        {
            seal_rva = Some(*target);
            seal_call_sites = sites.clone();
        }
    } else {
        let seal_window = seal_compute_call.saturating_sub(0x40)..=seal_compute_call;
        for &(_, rva, target) in &bl_calls {
            if !seal_window.contains(&target) {
                continue;
            }
            if let Some(existing) = seal_rva
                && existing != target
            {
                return None;
            }
            seal_rva = Some(target);
            seal_call_sites.push(rva);
        }
    }
    let seal_rva = seal_rva?;
    if seal_call_sites.is_empty() {
        return None;
    }

    let seal_start_idx = (seal_rva - text_rva) / 4;
    let mut seal_return_rva = None;
    for idx in seal_start_idx..(seal_start_idx + 512).min(word_count) {
        if word_at(text, idx)? == SEAL_RETURN_INSTRUCTION {
            seal_return_rva = Some(text_rva + idx * 4);
            break;
        }
    }
    let seal_return_rva = seal_return_rva?;
    let seal_end_idx = (seal_return_rva - text_rva) / 4;

    // 5. Extract `Guard` field offsets inside `Guard::seal` (`x19` = guard, `x20` = source Run).
    let [selected_offset, _, array_ptr_offset, _] = array;
    let mut twin_vec_offset = None;
    let mut twin_mirror_offset = None;
    let mut twin_selected_offset = None;
    let mut twin_armed_offset = None;
    let mut twin_hash_rva = None;

    for idx in seal_start_idx..seal_end_idx {
        let w = word_at(text, idx)?;
        let rva = text_rva + idx * 4;
        // `ldr x0, [x19, #ptr_off]` paired near `ldr x1, [x20, #array_ptr_offset]`.
        if w & 0xffc0_03ff == (0xf940_0000 | (19 << 5)) {
            let ptr_off = (((w >> 10) & 0xfff) as usize) * 8;
            if ptr_off >= 8 {
                twin_vec_offset = Some(ptr_off - 8);
            }
        }
        // `str q0, [x19, #twin_mirror_offset]`.
        if w & 0xffc0_03ff == (0x3d80_0000 | (19 << 5)) {
            twin_mirror_offset = Some((((w >> 10) & 0xfff) as usize) * 16);
        }
        // 0.8.13: `movz wN, #twin_mirror_offset; str q0, [x19, xN]`.
        if let Some(index_reg) = str_q_x19_register(w)
            && index_reg != 31
        {
            for back in 1..=4 {
                let Some(prev_idx) = idx.checked_sub(back) else {
                    break;
                };
                if prev_idx < seal_start_idx {
                    break;
                }
                let prev = word_at(text, prev_idx)?;
                if let Some(imm) = movz_unshifted(prev, index_reg) {
                    twin_mirror_offset = Some(imm);
                    break;
                }
                if (prev & 31) as u8 == index_reg {
                    break;
                }
            }
        }
        // `ldr xTmp, [x20, #selected_offset]` followed soon by `str xTmp, [x19, #twin_selected_offset]`.
        if w & 0xffc0_03e0 == (0xf940_0000 | (20 << 5))
            && (((w >> 10) & 0xfff) as usize) * 8 == selected_offset
        {
            let tmp_reg = w & 31;
            for lookahead in 1..=8 {
                if idx + lookahead >= seal_end_idx {
                    break;
                }
                let wn = word_at(text, idx + lookahead)?;
                if wn & 0xffc0_03ff == (0xf900_0000 | (19 << 5) | tmp_reg) {
                    twin_selected_offset = Some((((wn >> 10) & 0xfff) as usize) * 8);
                    break;
                }
            }
        }
        // `add x0, x19, #twin_armed_offset` immediately before `bl twin_hash`.
        if w & 0xffc0_03ff == (0x9100_0000 | (19 << 5))
            && let Some(next_w) = word_at(text, idx + 1)
            && let Some(target) = decode_bl(rva + 4, next_w)
            && (text_rva..text_end_rva).contains(&target)
        {
            twin_armed_offset = Some(((w >> 10) & 0xfff) as usize);
            twin_hash_rva = Some(target);
        }
    }

    let twin_vec_offset = twin_vec_offset?;
    let expected_mirror = (twin_vec_offset + 0x18) + (array_ptr_offset - 8);
    let expected_selected = (twin_vec_offset + 0x18) + selected_offset;
    let twin_mirror_offset = twin_mirror_offset.filter(|&off| off == expected_mirror)?;
    let twin_selected_offset = twin_selected_offset.filter(|&off| off == expected_selected)?;
    let twin_armed_offset = twin_armed_offset?;

    // 6. Decode `Session` -> `Guard` offset, `Session` -> `Run` offset, and `SessionMode`
    // from the `Guard::check` and `Guard::seal` call sites.
    let all_sites: Vec<usize> = check_call_sites
        .iter()
        .copied()
        .chain(seal_call_sites.iter().copied())
        .collect();
    let (session_guard_offset, session_run_offset) =
        decode_session_offsets(text_rva, text, &all_sites)?;
    let session_mode = decode_session_mode(text_rva, text, &all_sites, session_run_offset)?;

    // 7. Extract optional `Player` identity offset (`health_offset - 8`) from `compute_integrity`.
    let player_identity_offset =
        decode_player_identity_offset(text_rva, text, compute_integrity_rva, array[3]);

    // 8. Build critical-section RVA ranges covering guard routines, their in-module helpers,
    // and every `Session` check/seal call site.
    let guard_lo = twin_hash_rva
        .unwrap_or(seal_rva)
        .min(seal_rva)
        .min(check_rva)
        .min(compute_integrity_rva);
    let guard_hi = (compute_integrity_rva + 0x8000).min(text_end_rva);
    let mut critical_ranges = Vec::new();
    critical_ranges.push(guard_lo..guard_hi);

    let comp_start_idx = (compute_integrity_rva - text_rva) / 4;
    for idx in comp_start_idx..(comp_start_idx + 1200).min(word_count) {
        let w = word_at(text, idx)?;
        if w == SEAL_RETURN_INSTRUCTION {
            break;
        }
        let rva = text_rva + idx * 4;
        if let Some(callee) = decode_bl(rva, w)
            && (text_rva..text_end_rva).contains(&callee)
            && !(guard_lo..guard_hi).contains(&callee)
            // Exclude cold panic/stub tails at the very end of `__text`.
            && callee + 0x80000 < text_end_rva
        {
            let range = callee..(callee + 0x300).min(text_end_rva);
            if !critical_ranges
                .iter()
                .any(|existing| existing.start == range.start)
            {
                critical_ranges.push(range);
            }
        }
    }
    for site in all_sites {
        critical_ranges.push(site.saturating_sub(0x30)..(site + 0x30).min(text_end_rva));
    }

    let lifecycle = inline_targets.and_then(|targets| {
        let mut remaining = targets
            .into_iter()
            .filter(|(target, _)| *target != check_rva && *target != seal_rva);
        let hide_rva = remaining.next()?.0;
        if remaining.next().is_some() {
            return None;
        }
        Some(LifecycleRvas {
            check_rva,
            hide_rva,
            idle_rva: find_idle_loop(text_rva, text)?,
        })
    });
    let masked_key_rva = decode_masked_key_rva(text_rva, text, compute_integrity_rva);

    Some(IntegrityPlan {
        tamper_latch_rva,
        seal_rva,
        seal_return_rva,
        session_guard_offset,
        session_run_offset,
        session_mode,
        twin_armed_offset,
        twin_vec_offset,
        twin_mirror_offset,
        twin_selected_offset,
        player_identity_offset,
        masked_key_rva,
        lifecycle,
        critical_ranges,
    })
}

fn decode_reg_plus_offset(window: &[u32], pos: usize, dst: u8) -> Option<(u8, usize)> {
    let w = window[pos];
    // `add xDst, xBase, #imm12` (with optional lsl #12).
    if w & 0xff80_001f == (0x9100_0000 | dst as u32) {
        let base = ((w >> 5) & 31) as u8;
        let shift = if (w >> 22) & 1 != 0 { 12 } else { 0 };
        let imm = (((w >> 10) & 0xfff) as usize) << shift;
        if base != 31 {
            return Some((base, imm));
        }
    }
    // `add xDst, xBase, xOffReg` preceded by `movz wOffReg, #imm16`.
    if w & 0xffe0_fc1f == (0x8b00_0000 | dst as u32) {
        let base = ((w >> 5) & 31) as u8;
        let off_reg = ((w >> 16) & 31) as u8;
        if base != 31 && off_reg != 31 {
            for back in (0..pos).rev() {
                let pw = window[back];
                if pw & 0x7f80_001f == (0x5280_0000 | off_reg as u32) {
                    let shift = (((pw >> 21) & 3) as usize) * 16;
                    let imm = (((pw >> 5) & 0xffff) as usize) << shift;
                    return Some((base, imm));
                }
                if (pw & 31) as u8 == off_reg {
                    break;
                }
            }
        }
    }
    None
}

fn trace_reg_plus_offset(window: &[u32], pos: usize, mut register: u8) -> Option<(u8, usize)> {
    let mut accumulated = 0usize;
    for current in (0..=pos).rev() {
        if let Some((base, offset)) = decode_reg_plus_offset(window, current, register) {
            return Some((base, accumulated.checked_add(offset)?));
        }
        let word = window[current];
        if word & 0xffe0_0c00 == 0xf840_0c00 && ((word >> 5) & 31) as u8 == register {
            let mut immediate = ((word >> 12) & 0x1ff) as isize;
            if immediate & 0x100 != 0 {
                immediate -= 0x200;
            }
            accumulated = accumulated.checked_add_signed(immediate)?;
            continue;
        }
        if word & 0xffe0_ffe0 == 0xaa00_03e0 && (word & 31) as u8 == register {
            register = ((word >> 16) & 31) as u8;
            continue;
        }
        if (word & 31) as u8 == register {
            break;
        }
    }
    (accumulated != 0).then_some((register, accumulated))
}

fn trace_register_alias(window: &[u32], pos: usize, mut register: u8) -> u8 {
    for current in (0..pos).rev() {
        let word = window[current];
        if word & 0xffe0_ffe0 == 0xaa00_03e0 && (word & 31) as u8 == register {
            register = ((word >> 16) & 31) as u8;
            continue;
        }
        if (word & 31) as u8 == register {
            break;
        }
    }
    register
}

fn decode_session_offsets(
    text_rva: usize,
    text: &[u8],
    call_sites: &[usize],
) -> Option<(usize, usize)> {
    for &site in call_sites {
        let end_idx = (site - text_rva) / 4;
        let start_idx = end_idx.saturating_sub(64);
        let window: Vec<u32> = (start_idx..end_idx)
            .filter_map(|i| word_at(text, i))
            .collect();
        let mut guard_candidate = None;
        let mut run_candidates = Vec::new();
        for pos in 0..window.len() {
            if let Some((base, off)) = decode_reg_plus_offset(&window, pos, 0) {
                guard_candidate = Some((trace_register_alias(&window, pos, base), off));
            }
            if let Some((base, off)) = decode_reg_plus_offset(&window, pos, 1) {
                run_candidates.push((trace_register_alias(&window, pos, base), off));
            }
            // `csel x1, xzr, xTmp, eq` (`0x9a80_03e1 | (rm << 16)`).
            let w = window[pos];
            if w & 0xffe0_ffff == 0x9a80_03e1 {
                let rm = ((w >> 16) & 31) as u8;
                for prev in (0..pos).rev() {
                    if let Some((base, off)) = trace_reg_plus_offset(&window, prev, rm) {
                        run_candidates.push((trace_register_alias(&window, prev, base), off));
                        break;
                    }
                }
            }
        }
        if let Some((g_base, g_off)) = guard_candidate {
            for (r_base, r_off) in run_candidates {
                if r_base == g_base && r_off != g_off {
                    return Some((g_off, r_off));
                }
            }
        }
    }
    None
}

fn decode_session_mode(
    text_rva: usize,
    text: &[u8],
    call_sites: &[usize],
    session_run_offset: usize,
) -> Option<SessionMode> {
    for &site in call_sites {
        let end_idx = (site - text_rva) / 4;
        let start_idx = end_idx.saturating_sub(20);
        let window: Vec<u32> = (start_idx..end_idx)
            .filter_map(|i| word_at(text, i))
            .collect();
        for pos in 0..window.len() {
            let w = window[pos];
            // 0.8.10+: `ldp x9, x8, [xBase, #off]` (` base != sp `) followed by `eor x9, x9, #0x2` (`0xd27f0129`).
            if w & 0xffc0_0000 == 0xa940_0000 {
                let rn = ((w >> 5) & 31) as u8;
                let rt = (w & 31) as u8;
                let imm7 = ((w >> 15) & 0x7f) as isize;
                if rn != 31 && imm7 < 64 {
                    let offset = (imm7 as usize) * 8;
                    if window.get(pos + 1).is_some_and(|&nw| {
                        nw & 0xffff_fc00 == 0xd27f_0000
                            && (nw & 31) as u8 == rt
                            && ((nw >> 5) & 31) as u8 == rt
                    }) {
                        return Some(SessionMode::PairAt { offset });
                    }
                }
            }
            // 0.8.5: `ldr xTmp, [xBase, #off]` (`off != session_run_offset`) followed by `cmp xTmp, #2`.
            if w & 0xffc0_0000 == 0xf940_0000 {
                let rn = ((w >> 5) & 31) as u8;
                let rt = (w & 31) as u8;
                let offset = (((w >> 10) & 0xfff) as usize) * 8;
                if rn != 31
                    && offset != session_run_offset
                    && offset > 0
                    && window
                        .get(pos + 1)
                        .is_some_and(|&nw| nw == (0xf100_081f | ((rt as u32) << 5)))
                {
                    return Some(SessionMode::WordAt { offset });
                }
            }
        }
    }
    None
}

fn decode_player_identity_offset(
    text_rva: usize,
    text: &[u8],
    compute_integrity_rva: usize,
    stride: usize,
) -> Option<usize> {
    let start_idx = (compute_integrity_rva - text_rva) / 4;
    let word_count = text.len() / 4;
    // Find the player loop register (`madd xEnd, xCount, xStride, xPlayerPtr` where stride matches).
    let mut player_reg = None;
    let mut loop_start = start_idx;
    for idx in start_idx..(start_idx + 600).min(word_count) {
        let w = word_at(text, idx)?;
        if w & 0x7f80_0000 == 0x5280_0000 && (((w >> 5) & 0xffff) as usize) == stride {
            let stride_reg = (w & 31) as u8;
            if let Some(nw) = word_at(text, idx + 1)
                && nw & 0xffe0_8000 == 0x9b00_0000
                && (((nw >> 16) & 31) as u8 == stride_reg || ((nw >> 5) & 31) as u8 == stride_reg)
            {
                player_reg = Some(((nw >> 10) & 31) as u8);
                loop_start = idx + 2;
                break;
            }
        }
    }
    let player_reg = player_reg?;
    for idx in loop_start..(loop_start + 120).min(word_count) {
        let w = word_at(text, idx)?;
        // First 12-byte Decimal load (`ldr xTmp, [xPlayer, #health_off]` then `ldr wTmp, [xPlayer, #health_off + 8]`).
        if w & 0xffc0_03e0 == (0xf940_0000 | ((player_reg as u32) << 5)) {
            let off = (((w >> 10) & 0xfff) as usize) * 8;
            if (0x88..0x180).contains(&off) {
                for look in 1..=10 {
                    if let Some(lw) = word_at(text, idx + look)
                        && lw & 0xffc0_03e0 == (0xb940_0000 | ((player_reg as u32) << 5))
                        && (((lw >> 10) & 0xfff) as usize) * 4 == off + 8
                    {
                        return Some(off - 8);
                    }
                }
            }
        }
    }
    None
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    pub build: String,
    pub raw_mask: u32,
    pub active_fields: Vec<&'static str>,
    pub reward_blocking_fields: Vec<&'static str>,
    pub reward_blocked: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub before: State,
    pub after: State,
    pub new_fields: Vec<&'static str>,
    pub new_reward_blocking_fields: Vec<&'static str>,
    pub elapsed_ms: u64,
}

fn fields(mask: u32) -> Vec<&'static str> {
    let mut active = Vec::new();
    for (bit, name) in FIELD_NAMES.iter().enumerate() {
        let bit_mask = 1_u32.wrapping_shl(bit as u32);
        if mask & bit_mask != 0 {
            active.push(*name);
        }
    }
    active
}

fn state(build: &str, mask: u32) -> State {
    let reward_mask = mask & REWARD_BLOCKING_MASK;
    State {
        build: build.to_owned(),
        raw_mask: mask,
        active_fields: fields(mask),
        reward_blocking_fields: fields(reward_mask),
        reward_blocked: reward_mask != 0,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealRequest {
    pub function: usize,
    pub guard: usize,
    pub source: usize,
    pub return_pc: usize,
}

/// Selects the guard and source object hashed by the simulation loop.
pub fn seal_request(
    plan: &IntegrityPlan,
    base: usize,
    run: usize,
    mode_a_disabled: bool,
    mode_b: u64,
) -> Option<SealRequest> {
    let container = run.checked_sub(plan.session_run_offset)?;
    let guard = container.checked_add(plan.session_guard_offset)?;
    let source = if mode_a_disabled || mode_b == SEAL_DISABLED_MODE {
        0
    } else {
        run
    };
    Some(SealRequest {
        function: base.checked_add(plan.seal_rva)?,
        guard,
        source,
        return_pc: base.checked_add(plan.seal_return_rva)?,
    })
}

pub fn read_session_mode_disabled(
    reader: &Reader,
    container: usize,
    mode: SessionMode,
) -> io::Result<bool> {
    match mode {
        SessionMode::WordAt { offset } => {
            let mut raw = [0u8; 8];
            reader.read(
                container.checked_add(offset).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Invalid Session mode address.")
                })?,
                &mut raw,
            )?;
            Ok(u64::from_le_bytes(raw) == SEAL_DISABLED_MODE)
        }
        SessionMode::PairAt { offset } => {
            let mut raw = [0u8; 16];
            reader.read(
                container.checked_add(offset).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Invalid Session mode address.")
                })?,
                &mut raw,
            )?;
            let first = u64::from_le_bytes(raw[..8].try_into().unwrap());
            let second = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            Ok(first == SEAL_DISABLED_MODE && second == 0)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GuardSnapshot {
    armed: u64,
    twin_armed: u64,
    mode_a_disabled: bool,
    mode_b: u64,
    twin_vec: [usize; 3],
    twin_mirror: [usize; 3],
    twin_selected: usize,
}

fn guard_matches_live_run(
    snapshot: &GuardSnapshot,
    hero: usize,
    count: usize,
    selected: usize,
) -> bool {
    let [cap, ptr, len] = snapshot.twin_vec;
    snapshot.armed == 1
        && snapshot.twin_armed == 1
        && !snapshot.mode_a_disabled
        && snapshot.mode_b != SEAL_DISABLED_MODE
        && (1..=64).contains(&cap)
        && cap >= count
        && ptr >= 0x1_0000_0000
        && ptr.is_multiple_of(8)
        && ptr != hero
        && len == count
        && snapshot.twin_mirror == snapshot.twin_vec
        && snapshot.twin_selected == selected
}

fn read_guard_snapshot(
    reader: &Reader,
    plan: &LiveRunLayout,
    run: usize,
) -> io::Result<GuardSnapshot> {
    let container = run
        .checked_sub(plan.session_run_offset)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid Run address."))?;
    let guard = container
        .checked_add(plan.session_guard_offset)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid Guard address."))?;
    let mut armed = [0u8; 8];
    let mut twin_armed = [0u8; 8];
    let mut mode_b = [0u8; 8];
    let mut twin_vec_raw = [0u8; 24];
    let mut twin_mirror_raw = [0u8; 24];
    let mut twin_selected = [0u8; 8];
    reader.read(guard, &mut armed)?;
    reader.read(guard + plan.twin_armed_offset, &mut twin_armed)?;
    let mode_a_disabled = read_session_mode_disabled(reader, container, plan.session_mode)?;
    reader.read(run, &mut mode_b)?;
    reader.read(guard + plan.twin_vec_offset, &mut twin_vec_raw)?;
    reader.read(guard + plan.twin_mirror_offset, &mut twin_mirror_raw)?;
    reader.read(guard + plan.twin_selected_offset, &mut twin_selected)?;
    let words = |raw: [u8; 24]| {
        [
            usize::from_le_bytes(raw[..8].try_into().unwrap()),
            usize::from_le_bytes(raw[8..16].try_into().unwrap()),
            usize::from_le_bytes(raw[16..24].try_into().unwrap()),
        ]
    };
    Ok(GuardSnapshot {
        armed: u64::from_le_bytes(armed),
        twin_armed: u64::from_le_bytes(twin_armed),
        mode_a_disabled,
        mode_b: u64::from_le_bytes(mode_b),
        twin_vec: words(twin_vec_raw),
        twin_mirror: words(twin_mirror_raw),
        twin_selected: usize::from_le_bytes(twin_selected),
    })
}

/// Confirms that `run` is the live `Session + session_run_offset` instance backed
/// by an initialized `Guard` at `Session + session_guard_offset`, rather than a
/// stale stack copy or the `Guard`'s own twin player array.
pub fn verify_live_run(
    reader: &Reader,
    plan: &IntegrityPlan,
    run: usize,
    hero: usize,
    count: usize,
    selected: usize,
) -> bool {
    verify_live_run_layout(reader, &plan.into(), run, hero, count, selected)
}

pub(crate) fn verify_live_run_layout(
    reader: &Reader,
    plan: &LiveRunLayout,
    run: usize,
    hero: usize,
    count: usize,
    selected: usize,
) -> bool {
    for attempt in 0..3 {
        let Ok(snapshot) = read_guard_snapshot(reader, plan, run) else {
            return false;
        };
        if guard_matches_live_run(&snapshot, hero, count, selected) {
            return true;
        }
        if snapshot.armed != 1 || attempt == 2 {
            return false;
        }
        thread::sleep(Duration::from_millis(1));
    }
    false
}

/// Returns true when `addr` (`pc` or `lr`) falls inside `Guard::seal`,
/// `Guard::check`, `compute_integrity`, `twin_hash`, or one of their call sites.
pub fn addr_in_guard_critical_section(plan: &IntegrityPlan, base: usize, addr: usize) -> bool {
    let Some(rva) = addr.checked_sub(base) else {
        return false;
    };
    plan.critical_ranges
        .iter()
        .any(|range| range.contains(&rva))
}

pub fn allows_write(state: &State) -> bool {
    state.raw_mask == 0
}

pub fn read_latch(
    reader: &Reader,
    base: usize,
    build: &str,
    tamper_latch_rva: usize,
) -> io::Result<State> {
    let address = base
        .checked_add(tamper_latch_rva)
        .ok_or_else(|| io::Error::other("Invalid integrity-latch address."))?;
    let mut raw = [0; 4];
    reader.read(address, &mut raw)?;
    Ok(state(build, u32::from_le_bytes(raw)))
}

pub fn observe_latch(
    session: &Session,
    base: usize,
    build: &str,
    tamper_latch_rva: usize,
    before: State,
    stop: &AtomicBool,
) -> io::Result<Observation> {
    let reader = Reader::open(session)?;
    let started = Instant::now();
    let mut after = before.clone();
    while started.elapsed() < OBSERVATION_WINDOW {
        if stop.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Integrity observation stopped.",
            ));
        }
        after = read_latch(&reader, base, build, tamper_latch_rva)?;
        if after.raw_mask != before.raw_mask {
            break;
        }
        thread::sleep(POLL_INTERVAL);
    }
    let new_mask = after.raw_mask & !before.raw_mask;
    let new_reward_mask = new_mask & REWARD_BLOCKING_MASK;
    Ok(Observation {
        before,
        after,
        new_fields: fields(new_mask),
        new_reward_blocking_fields: fields(new_reward_mask),
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_fields_and_reward_blocking_mask() {
        let value = state(BUILD_085, (1 << 12) | (1 << 14) | (1 << 15));
        assert_eq!(value.active_fields, vec!["stats", "checks", "twin"]);
        assert_eq!(value.reward_blocking_fields, vec!["stats", "twin"]);
        assert!(value.reward_blocked);
    }

    #[test]
    fn reports_only_new_bits() {
        let before = 1 << 12;
        let after = before | (1 << 14);
        assert_eq!(fields(after & !before), vec!["checks"]);
        assert!(after & REWARD_BLOCKING_MASK != 0);
    }

    #[test]
    fn keeps_latch_field_order_stable() {
        assert_eq!(FIELD_NAMES.len(), 17);
        assert_eq!(FIELD_NAMES[0], "config");
        assert_eq!(FIELD_NAMES[15], "twin");
        assert_eq!(FIELD_NAMES.get(16).copied(), Some("event_currency"));
    }

    #[test]
    fn decodes_0810_event_currency_as_reward_blocking() {
        let value = state(BUILD_0810, 1 << 16);
        assert_eq!(value.active_fields, vec!["event_currency"]);
        assert_eq!(value.reward_blocking_fields, vec!["event_currency"]);
        assert!(value.reward_blocked);
    }

    #[test]
    fn seal_request_follows_periodic_check_for_both_085_and_0810() {
        let base = 0x1000_0000_0000;
        let container = 0x2000_0000_0000;

        let p085 = plan_085();
        let run_085 = container + RUN_OFFSET_085;
        let live_085 = seal_request(&p085, base, run_085, false, 1).unwrap();
        assert_eq!(live_085.function, base + SEAL_RVA_085);
        assert_eq!(live_085.guard, container + GUARD_OFFSET_085);
        assert_eq!(live_085.source, run_085);
        assert_eq!(live_085.return_pc, base + SEAL_RETURN_RVA_085);
        assert_eq!(
            seal_request(&p085, base, run_085, true, 0).unwrap().source,
            0
        );
        assert_eq!(
            seal_request(&p085, base, run_085, false, SEAL_DISABLED_MODE)
                .unwrap()
                .source,
            0
        );
        assert!(seal_request(&p085, base, RUN_OFFSET_085 - 1, false, 1).is_none());

        let p0810 = plan_0810();
        let run_0810 = container + RUN_OFFSET_0810;
        let live_0810 = seal_request(&p0810, base, run_0810, false, 1).unwrap();
        assert_eq!(live_0810.function, base + SEAL_RVA_0810);
        assert_eq!(live_0810.guard, container + GUARD_OFFSET_0810);
        assert_eq!(live_0810.source, run_0810);
        assert_eq!(live_0810.return_pc, base + SEAL_RETURN_RVA_0810);
        assert_eq!(
            seal_request(&p0810, base, run_0810, true, 1)
                .unwrap()
                .source,
            0
        );
    }

    #[test]
    fn live_run_guard_rejects_twin_and_unsealed_copies() {
        let hero = 0x357e_fb15_0000;
        let twin = 0x357e_fb12_8000;
        let valid = GuardSnapshot {
            armed: 1,
            twin_armed: 1,
            mode_a_disabled: false,
            mode_b: 1,
            twin_vec: [4, twin, 1],
            twin_mirror: [4, twin, 1],
            twin_selected: 0,
        };
        assert!(guard_matches_live_run(&valid, hero, 1, 0));

        let mut twin_alias = valid;
        twin_alias.twin_vec[1] = hero;
        twin_alias.twin_mirror[1] = hero;
        assert!(!guard_matches_live_run(&twin_alias, hero, 1, 0));

        let mut unsealed = valid;
        unsealed.armed = 0;
        assert!(!guard_matches_live_run(&unsealed, hero, 1, 0));

        let mut disabled = valid;
        disabled.mode_a_disabled = true;
        assert!(!guard_matches_live_run(&disabled, hero, 1, 0));
    }

    #[test]
    fn marked_process_rejects_another_write() {
        let clean = state(BUILD_0810, 0);
        let marked = state(BUILD_0810, 1 << 12);
        assert!(allows_write(&clean));
        assert!(!allows_write(&marked));
        assert!(marked.reward_blocked);
    }

    #[test]
    fn critical_section_covers_0810_guard_callees_and_session_sites() {
        let base = 0x1_0000_0000usize;
        let plan = plan_0810();
        for rva in [
            0x0680_0f68, // twin_hash
            SEAL_RVA_0810,
            0x0680_2a10, // Guard::check
            0x0680_a6c4, // mark_tampered
            0x0680_a7ec, // compute_integrity
            0x0509_bfb0, // compute_integrity formatting helper
            0x0606_e914, // Session pre-step check
            0x0606_ebd4, // Session post-step seal
            0x0609_53ec, // Session pre-action check
            0x0609_546c, // Session post-action seal
        ] {
            assert!(
                addr_in_guard_critical_section(&plan, base, base + rva),
                "expected RVA {rva:#x} to be inside 0.8.10 critical section"
            );
        }
        assert!(!addr_in_guard_critical_section(
            &plan,
            base,
            base + 0x0010_0000
        ));
        assert!(!addr_in_guard_critical_section(&plan, base, base - 4));
    }

    #[test]
    fn fails_closed_when_latch_is_present_without_decodable_guard() {
        // `__text` at RVA 0x1000 containing only `adrp x8, +0x10000; add x8, x8, #0x67c; ldset w0, w8, [x8]`.
        let words = [
            0x9000_0088u32, // adrp x8, +0x10000
            0x9119_f108,    // add x8, x8, #0x67c
            0xb820_3108,    // ldset w0, w8, [x8]
            0xd65f_03c0,    // ret
        ];
        let mut text = Vec::new();
        for w in words {
            text.extend_from_slice(&w.to_le_bytes());
        }
        let support = analyze_mach_o("futurebuild00", 0x1000, &text, [6208, 4488, 4480, 9688]);
        assert_eq!(
            support,
            GuardSupport::UnsupportedLatch {
                tamper_latch_rva: 0x1167c
            }
        );
    }

    #[test]
    fn new_reborn_build_uses_lifecycle_even_if_dynamic_scan_changes() {
        let words = [0x9000_0088u32, 0x9119_f108, 0xb820_3108, 0xd65f_03c0];
        let text = words
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        assert_eq!(
            analyze_mach_o(
                BUILD_5D717F80DF5F,
                0x1000,
                &text,
                [0x2150, 0x1468, 0x1460, 0x2e98],
            ),
            GuardSupport::Lifecycle(plan_5d717f80df5f())
        );
        assert_eq!(
            analyze_mach_o(
                BUILD_5D717F80DF5F,
                0x1000,
                &[],
                [0x2150, 0x1468, 0x1460, 0x2e98],
            ),
            GuardSupport::Lifecycle(plan_5d717f80df5f())
        );
        let layout = LiveRunLayout::from(&plan_5d717f80df5f());
        assert_eq!(layout.session_guard_offset, 0x68c0);
        assert_eq!(layout.session_run_offset, 0x1c8);
        assert_eq!(layout.twin_vec_offset, 0xb0);
        assert_eq!(layout.player_identity_offset, Some(0xf0));
        assert!(guard_lifecycle("unknown_build").is_none());
    }

    #[test]
    fn dynamically_decodes_installed_0810_binary_when_present() {
        let path = std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
            .join("Library/Application Support/Azeroth Survivors/AzerothSurvivorsGame");
        let Ok(blob) = std::fs::read(&path) else {
            return;
        };
        let Some((text_rva, text)) = crate::hunt::text_section_for_test(&blob) else {
            return;
        };
        let Some((ldset_idx, latch_rva)) = find_tamper_latch(text_rva, text) else {
            return;
        };
        if latch_rva != TAMPER_LATCH_RVA_0810 {
            return;
        }
        // Verify the dynamic instruction decoder independently matches `plan_0810()`
        // even when given an unknown build string (so `for_build` fallback is not used).
        let support = analyze_mach_o(
            "unlisted_0810_build",
            text_rva,
            text,
            [6208, 4488, 4480, 9688],
        );
        let decoded = support
            .reseal_plan()
            .expect("dynamically decode 0.8.10 guard");
        let preset = plan_0810();
        assert_eq!(decoded.tamper_latch_rva, preset.tamper_latch_rva);
        assert_eq!(decoded.seal_rva, preset.seal_rva);
        assert_eq!(decoded.seal_return_rva, preset.seal_return_rva);
        assert_eq!(decoded.session_guard_offset, preset.session_guard_offset);
        assert_eq!(decoded.session_run_offset, preset.session_run_offset);
        assert_eq!(decoded.session_mode, preset.session_mode);
        assert_eq!(decoded.twin_armed_offset, preset.twin_armed_offset);
        assert_eq!(decoded.twin_vec_offset, preset.twin_vec_offset);
        assert_eq!(decoded.twin_mirror_offset, preset.twin_mirror_offset);
        assert_eq!(decoded.twin_selected_offset, preset.twin_selected_offset);
        assert_eq!(
            decoded.player_identity_offset,
            preset.player_identity_offset
        );
        let _ = ldset_idx;
    }

    #[test]
    fn recognizes_0813_register_offset_twin_mirror_store() {
        // `mov w9, #0x1408; str q0, [x19, x9]` from Guard::seal in 0.8.13.
        assert_eq!(movz_unshifted(0x5282_8109, 9), Some(0x1408));
        assert_eq!(str_q_x19_register(0x3ca9_6a60), Some(9));
        assert_eq!(str_q_x19_register(0x3d80_0260), None);
    }

    #[test]
    fn dynamically_decodes_installed_0813_binary_when_present() {
        let path = std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
            .join("Library/Application Support/Azeroth Survivors/AzerothSurvivorsGame");
        let Ok(blob) = std::fs::read(&path) else {
            return;
        };
        let Some((text_rva, text)) = crate::hunt::text_section_for_test(&blob) else {
            return;
        };
        let Some((ldset_idx, latch_rva)) = find_tamper_latch(text_rva, text) else {
            return;
        };
        if latch_rva != TAMPER_LATCH_RVA_0813 {
            return;
        }
        let support = analyze_mach_o(
            "unlisted_0813_build",
            text_rva,
            text,
            [6680, 4960, 4952, 9968],
        );
        let decoded = support
            .reseal_plan()
            .expect("dynamically decode 0.8.13 guard");
        let preset = plan_0813();
        assert_eq!(decoded.tamper_latch_rva, preset.tamper_latch_rva);
        assert_eq!(decoded.seal_rva, preset.seal_rva);
        assert_eq!(decoded.seal_return_rva, preset.seal_return_rva);
        assert_eq!(decoded.session_guard_offset, preset.session_guard_offset);
        assert_eq!(decoded.session_run_offset, preset.session_run_offset);
        assert_eq!(decoded.session_mode, preset.session_mode);
        assert_eq!(decoded.twin_armed_offset, preset.twin_armed_offset);
        assert_eq!(decoded.twin_vec_offset, preset.twin_vec_offset);
        assert_eq!(decoded.twin_mirror_offset, preset.twin_mirror_offset);
        assert_eq!(decoded.twin_selected_offset, preset.twin_selected_offset);
        assert_eq!(
            decoded.player_identity_offset,
            preset.player_identity_offset
        );
        assert_eq!(decoded.critical_ranges, preset.critical_ranges);
        let _ = ldset_idx;
    }

    #[test]
    fn dynamically_decodes_installed_inline_lifecycle_when_present() {
        let path = std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
            .join("Library/Application Support/Azeroth Survivors/AzerothSurvivorsGame");
        let Ok(blob) = std::fs::read(&path) else {
            return;
        };
        let Some((text_rva, text)) = crate::hunt::text_section_for_test(&blob) else {
            return;
        };
        let Some((_, latch_rva)) = find_tamper_latch(text_rva, text) else {
            return;
        };
        if latch_rva != 0x0941_a1f0 {
            return;
        }
        let support = analyze_mach_o(
            "unlisted_inline_build",
            text_rva,
            text,
            [0x2278, 0x1a10, 0x1a08, 0x35e8],
        );
        let GuardSupport::Lifecycle(plan) = support else {
            panic!("expected a dynamically decoded lifecycle");
        };
        assert_eq!(plan.session_guard_offset, 0x6b90);
        assert_eq!(plan.session_run_offset, 0xa0);
        assert_eq!(plan.masked_key_rva, Some(0x0940_7790));
        assert_eq!(
            plan.lifecycle,
            Some(LifecycleRvas {
                check_rva: 0x056a_134c,
                hide_rva: 0x056a_09f8,
                idle_rva: 0x0443_d87c,
            })
        );
    }
}
