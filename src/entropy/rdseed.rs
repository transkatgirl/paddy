//! Direct reads of the CPU's hardware random number generator: the RDSEED
//! instruction on x86 and the RNDRRS register on AArch64.
//!
//! All of the program's unsafe code is here or in `fsutil::windows`. A read
//! is sound only if the CPU has the instruction; [`RdSeed::detect`]
//! establishes that and is the only way to obtain an [`RdSeed`]. It also
//! refuses CPUs whose generator is known to be faulty (see
//! [`CpuRngError::Distrusted`]).

use super::CpuRngError;

/// Consecutive attempts per [`RdSeed::read`]. Both instructions fail
/// transiently when the CPU's entropy source can't keep up, and are meant to
/// be retried after a pause.
const TRIES: u32 = 128;

/// Proof that the CPU has the instruction: made only by [`RdSeed::detect`].
pub struct RdSeed(());

impl RdSeed {
    /// Errors with [`CpuRngError::Unsupported`] if no generator is detected,
    /// or [`CpuRngError::Distrusted`] if the CPU's isn't trusted.
    pub fn detect() -> Result<RdSeed, CpuRngError> {
        usable().map(|()| RdSeed(()))
    }

    /// Returns a random 64-bit value, or `None` if the CPU had none ready in
    /// [`TRIES`] attempts. A later call may succeed.
    pub fn read(&mut self) -> Option<u64> {
        for _ in 0..TRIES {
            // SAFETY: `RdSeed` exists only if `detect` found the instruction.
            if let Some(word) = unsafe { attempt() } {
                return Some(word);
            }
            std::hint::spin_loop();
        }
        None
    }
}

/// Zen, the first AMD family whose generator is trusted. On earlier ones
/// RDRAND can report success and return a constant
/// (https://github.com/systemd/systemd/issues/11810), which is reason enough
/// not to trust the same generator through RDSEED.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const FIRST_GOOD_AMD_FAMILY: u32 = 0x17;

/// Zen 5, whose generator a 32-bit build doesn't trust. Its 32-bit RDSEED
/// can report success and return zero
/// (https://www.amd.com/en/resources/product-security/bulletin/amd-sb-7055.html);
/// the 64-bit form is unaffected but unavailable to a 32-bit build. Fixed
/// microcode can't be detected from here, so the whole family is refused.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const AMD_FAMILY_WITH_BAD_RDSEED32: u32 = 0x1A;

/// Family and model of Cyan Skillfish (a Zen 2, found on the BC-250 board),
/// which isn't trusted at either width. Its RDSEED reports success and
/// always returns 0xFFFFFFFF, though its RDRAND works, and no microcode
/// fixes it: Linux hides the instruction there (commit 5b937a1ed64e,
/// "x86/rdrand: Disable RDSEED on AMD Cyan Skillfish").
///
/// Only stepping 0 has been reported. Every stepping is refused, as nothing
/// says that another is any better.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const AMD_MODEL_WITH_BAD_RDSEED: (u32, u32) = (0x17, 0x47);

/// Whether the generator is trusted on the AMD CPU with this CPUID leaf 1
/// EAX, at the RDSEED width in use.
///
/// Only these AMD CPUs are known to report success for values that aren't
/// random: nothing of the kind is known of another vendor's RDSEED, or of
/// RNDRRS. (A generator that starts repeating one value is refused on any
/// CPU: see `CpuRng`.)
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn good_amd(eax: u32, reads_32_bits: bool) -> bool {
    let family = family(eax);
    family >= FIRST_GOOD_AMD_FAMILY
        && (family, model(eax)) != AMD_MODEL_WITH_BAD_RDSEED
        && !(reads_32_bits && family == AMD_FAMILY_WITH_BAD_RDSEED32)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn usable() -> Result<(), CpuRngError> {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::__cpuid;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::__cpuid;

    if !std::arch::is_x86_feature_detected!("rdseed") {
        return Err(CpuRngError::Unsupported);
    }
    // The vendor string is in EBX, EDX, ECX, in that order.
    let vendor = __cpuid(0);
    let amd = [vendor.ebx, vendor.edx, vendor.ecx]
        == [*b"Auth", *b"enti", *b"cAMD"].map(u32::from_le_bytes);
    // A 32-bit build reads with the 32-bit RDSEED (see `attempt`).
    if amd && !good_amd(__cpuid(1).eax, cfg!(target_arch = "x86")) {
        return Err(CpuRngError::Distrusted);
    }
    Ok(())
}

/// The CPU family from CPUID leaf 1 EAX: the base family, plus the extended
/// family if the base is 0xF.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn family(eax: u32) -> u32 {
    let base = (eax >> 8) & 0xF;
    let extended = (eax >> 20) & 0xFF;
    if base == 0xF { base + extended } else { base }
}

/// The CPU model from CPUID leaf 1 EAX: the base model, with the extended
/// model as its high digit if the base family is 6 or 0xF.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn model(eax: u32) -> u32 {
    let base = (eax >> 4) & 0xF;
    let extended = (eax >> 16) & 0xF;
    match (eax >> 8) & 0xF {
        0x6 | 0xF => extended << 4 | base,
        _ => base,
    }
}

/// The standard library detects FEAT_RNG only on Linux and Android, so
/// elsewhere the operating system is asked directly.
#[cfg(target_arch = "aarch64")]
fn usable() -> Result<(), CpuRngError> {
    if std::arch::is_aarch64_feature_detected!("rand") || os_reports_rng() {
        Ok(())
    } else {
        Err(CpuRngError::Unsupported)
    }
}

/// macOS reports CPU features by name. The call fails for a name that it
/// doesn't know, which counts as unsupported.
#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
fn os_reports_rng() -> bool {
    use std::ffi::{c_char, c_int, c_void};

    unsafe extern "C" {
        fn sysctlbyname(
            name: *const c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> c_int;
    }

    let mut value: c_int = 0;
    let mut size = size_of::<c_int>();
    // SAFETY: the name is a C string, `value` has room for the `size` bytes
    // that the call may write to it, and nothing is being set.
    let found = unsafe {
        sysctlbyname(
            c"hw.optional.arm.FEAT_RNG".as_ptr(),
            (&raw mut value).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } == 0;
    found && value != 0
}

/// FreeBSD traps and emulates userspace reads of the CPU's ID registers (the
/// standard library reads this one there for the features that it does
/// detect). The top four bits report RNDR and RNDRRS.
#[cfg(all(target_arch = "aarch64", target_os = "freebsd"))]
fn os_reports_rng() -> bool {
    let isar0: u64;
    // SAFETY: the kernel emulates the read, which has no effect but the
    // output.
    unsafe {
        std::arch::asm!(
            "mrs {isar0}, ID_AA64ISAR0_EL1",
            isar0 = out(reg) isar0,
            options(nomem, nostack, preserves_flags),
        );
    }
    isar0 >> 60 != 0
}

/// No other operating system is asked. Windows has a feature query, but not
/// for this feature. NetBSD kills a process that reads an ID register
/// instead of emulating the read.
#[cfg(all(
    target_arch = "aarch64",
    not(any(target_os = "macos", target_os = "freebsd"))
))]
fn os_reports_rng() -> bool {
    false
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
fn usable() -> Result<(), CpuRngError> {
    Err(CpuRngError::Unsupported)
}

/// One RDSEED attempt. The intrinsic returns the carry flag: 1 on success.
///
/// # Safety
///
/// The CPU must have RDSEED.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "rdseed")]
unsafe fn attempt() -> Option<u64> {
    let mut word = 0;
    (std::arch::x86_64::_rdseed64_step(&mut word) == 1).then_some(word)
}

/// Two 32-bit RDSEED attempts: 32-bit x86 has no 64-bit form.
///
/// # Safety
///
/// The CPU must have RDSEED.
#[cfg(target_arch = "x86")]
#[target_feature(enable = "rdseed")]
unsafe fn attempt() -> Option<u64> {
    use std::arch::x86::_rdseed32_step;

    let (mut low, mut high) = (0, 0);
    (_rdseed32_step(&mut low) == 1 && _rdseed32_step(&mut high) == 1)
        .then_some(u64::from(high) << 32 | u64::from(low))
}

/// One RNDRRS attempt.
///
/// # Safety
///
/// The CPU must have RNDRRS (FEAT_RNG).
#[cfg(target_arch = "aarch64")]
unsafe fn attempt() -> Option<u64> {
    let word: u64;
    let ok: u64;
    // SAFETY: the caller guarantees that the register exists, and reading it
    // affects only the two outputs and the flags.
    unsafe {
        std::arch::asm!(
            // RNDRRS, by its encoding: not every assembler knows the name.
            "mrs {word}, S3_3_C2_C4_1",
            // Failure returns 0 with NZCV = 0100; success clears all flags. So
            // test Z.
            "cset {ok}, ne",
            word = out(reg) word,
            ok = out(reg) ok,
            options(nomem, nostack),
        );
    }
    (ok != 0).then_some(word)
}

/// Never called: no [`RdSeed`] exists on this architecture.
///
/// # Safety
///
/// Always safe. Unsafe only to match the real implementations.
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
unsafe fn attempt() -> Option<u64> {
    None
}

#[cfg(all(test, any(target_arch = "x86", target_arch = "x86_64")))]
mod tests {
    use super::*;

    #[test]
    fn family_adds_the_extended_family_to_a_full_base_family() {
        assert_eq!(family(0x0005_06E3), 0x06, "Intel Skylake");
        assert_eq!(family(0x0060_0F20), 0x15, "AMD Piledriver");
        assert_eq!(family(0x0070_0F01), 0x16, "AMD Jaguar");
        assert_eq!(family(0x0080_0F11), 0x17, "AMD Zen");
        assert_eq!(family(0x00B4_0F40), 0x1A, "AMD Zen 5");
        // The extended family is ignored unless the base family is 0xF.
        assert_eq!(family(0x0FF0_0600), 0x06);
    }

    #[test]
    fn models_have_the_extended_model_for_their_high_digit() {
        assert_eq!(model(0x0005_06E3), 0x5E, "Intel Skylake");
        assert_eq!(model(0x0060_0F20), 0x02, "AMD Piledriver");
        assert_eq!(model(0x0087_0F10), 0x71, "AMD Zen 2 (Matisse)");
        assert_eq!(model(0x0084_0F70), 0x47, "AMD Zen 2 (Cyan Skillfish)");
        assert_eq!(model(0x00B4_0F40), 0x44, "AMD Zen 5");
        // The extended model is ignored unless the base family is 6 or 0xF.
        assert_eq!(model(0x000F_0520), 0x02);
    }

    #[test]
    fn amd_cpus_with_a_bad_generator_are_declined() {
        for reads_32_bits in [false, true] {
            assert!(!good_amd(0x0060_0F20, reads_32_bits), "Piledriver");
            assert!(!good_amd(0x0070_0F01, reads_32_bits), "Jaguar");
            assert!(good_amd(0x0080_0F11, reads_32_bits), "Zen");
            assert!(good_amd(0x00A2_0F10, reads_32_bits), "Zen 3");
            // Zen 2 is trusted, except Cyan Skillfish at any stepping.
            assert!(good_amd(0x0087_0F10, reads_32_bits), "Matisse");
            assert!(good_amd(0x0086_0F01, reads_32_bits), "Renoir");
            assert!(!good_amd(0x0084_0F70, reads_32_bits), "Cyan Skillfish");
            assert!(!good_amd(0x0084_0F71, reads_32_bits), "Cyan Skillfish");
            // The models on either side of it.
            assert!(good_amd(0x0084_0F60, reads_32_bits));
            assert!(good_amd(0x0084_0F80, reads_32_bits));
            // The same model number in another family.
            assert!(good_amd(0x00A4_0F70, reads_32_bits));
        }
        // Zen 5: only the 32-bit RDSEED is bad.
        assert!(good_amd(0x00B4_0F40, false));
        assert!(!good_amd(0x00B4_0F40, true));
        assert_eq!(family(0x0084_0F70), 0x17);
        assert_eq!(family(0x00A2_0F10), 0x19);
    }
}
