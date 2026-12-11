use crate::spec::{
    Arch, CodeModel, LlvmAbi, StdCrate, StdSupport, Target, TargetMetadata, TargetOptions, base,
};

const LINKER_SCRIPT: &str = include_str!("./riscv64gc_unknown_xrs_linker_script.ld");

pub(crate) fn target() -> Target {
    Target {
        llvm_target: "riscv64".into(),
        metadata: TargetMetadata {
            description: Some("RISC-V xrs (RV64IMAFDC ISA)".into()),
            tier: Some(3),
            host_tools: Some(false),
            std: Some(true),
            standard_library_support: StdSupport::from_crate(StdCrate::Std),
        },
        pointer_width: 64,
        arch: Arch::RiscV64,
        data_layout: "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128".into(),
        options: TargetOptions {
            cpu: "generic-rv64".into(),
            features: "+m,+a,+f,+d,+c,+zicsr,+zifencei,+relax".into(),
            code_model: Some(CodeModel::Medium),
            max_atomic_width: Some(64),
            llvm_abiname: LlvmAbi::Lp64d,
            link_script: Some(LINKER_SCRIPT.into()),
            ..base::xrs::opts()
        },
    }
}
