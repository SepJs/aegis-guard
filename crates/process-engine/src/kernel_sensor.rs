//! Beta Kernel Sensor Abstraction (Linux eBPF CO-RE / Windows ETW / macOS EndpointSecurity).
//!
//! Probes host capabilities cleanly and falls back to `/proc` polling when kernel hooks
//! are unavailable or unprivileged. Keeps OS-specific stubs cohesive and dependency-free.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorKind {
    EbpfLinux,
    EtwWindows,
    EndpointSecurityMacos,
    ProcFallback,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelSensorStatus {
    pub active_sensor: SensorKind,
    pub mode: &'static str,
    pub stage: &'static str,
    pub btf_available: bool,
    pub bpffs_mounted: bool,
    pub fallback_active: bool,
    pub detail: String,
}

pub fn detect_kernel_sensor_status() -> KernelSensorStatus {
    #[cfg(target_os = "linux")]
    {
        let btf = std::path::Path::new("/sys/kernel/btf/vmlinux").exists();
        let bpffs = std::path::Path::new("/sys/fs/bpf").exists();
        let ebpf_obj = std::path::Path::new("ebpf/aegis_sensor.bpf.o").exists();
        let ready = btf && bpffs && ebpf_obj;
        return KernelSensorStatus {
            active_sensor: if ready { SensorKind::EbpfLinux } else { SensorKind::ProcFallback },
            mode: if ready { "eBPF CO-RE ringbuf (beta)" } else { "/proc user-space fallback" },
            stage: "beta",
            btf_available: btf,
            bpffs_mounted: bpffs,
            fallback_active: !ready,
            detail: if ready {
                "CO-RE eBPF artifact detected with BTF & bpffs ready.".into()
            } else {
                format!(
                    "Running safe /proc fallback (btf={}, bpffs={}, artifact={}). Compile ebpf/Makefile on Linux kernel >= 5.8.",
                    btf, bpffs, ebpf_obj
                )
            },
        };
    }

    #[cfg(target_os = "windows")]
    {
        return KernelSensorStatus {
            active_sensor: SensorKind::EtwWindows,
            mode: "Windows ETW consumer (beta skeleton)",
            stage: "beta",
            btf_available: false,
            bpffs_mounted: false,
            fallback_active: true,
            detail: "ETW Microsoft-Windows-Kernel-Process provider interface staged for elevated service mode.".into(),
        };
    }

    #[cfg(target_os = "macos")]
    {
        return KernelSensorStatus {
            active_sensor: SensorKind::EndpointSecurityMacos,
            mode: "macOS EndpointSecurity shim (beta skeleton)",
            stage: "beta",
            btf_available: false,
            bpffs_mounted: false,
            fallback_active: true,
            detail: "EndpointSecurity ES_EVENT_TYPE_NOTIFY_EXEC interface staged; requires Apple entitlement.".into(),
        };
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        KernelSensorStatus {
            active_sensor: SensorKind::ProcFallback,
            mode: "generic fallback",
            stage: "beta",
            btf_available: false,
            bpffs_mounted: false,
            fallback_active: true,
            detail: "Unsupported host OS for native kernel hooks; using polling fallback.".into(),
        }
    }
}
