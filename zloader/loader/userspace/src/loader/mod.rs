use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::sync::atomic::Ordering;
#[cfg(any(target_arch = "aarch64", test))]
use std::sync::atomic::AtomicI32;
use std::ffi::{c_char, CString};
use std::io::IoSlice;
use std::{mem, ptr};
use std::mem::MaybeUninit;
use std::path::{Path, PathBuf};
use std::time::Instant;
use anyhow::{anyhow, bail, Context, Result};
use jni_sys::JNINativeInterface__1_6;
use libloading::Symbol;
use log::{debug, error};
use nix::errno::Errno;
use nix::libc;

#[cfg(target_arch = "aarch64")]
use nix::libc::iovec;

use nix::libc::user_regs_struct;
use nix::sys::ptrace;
use nix::sys::signal::{kill, Signal};
use nix::sys::uio::{process_vm_writev, RemoteIoVec};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::Pid;
use procfs::process::Process;
use common::zygote::SpecializeArgs;
use common::platform::PacMode;
#[cfg(target_arch = "aarch64")]
use common::stack::clear_btype;
#[cfg(target_arch = "aarch64")]
use common::stack::walk_spec_lr_bounded;
use common::memfd::{MEMFD_NAME_C, MEMFD_SONAME};
use crate::{arch_select, symbols};
use crate::loader::args::Arg;


include!("types.rs");
include!("tracee.rs");
include!("scope_args.rs");
include!("remote_call.rs");
include!("inject_elf.rs");
include!("linker.rs");
include!("trace_patch.rs");
include!("scope_cache.rs");
include!("boot_cfg.rs");
include!("bridge32.rs");
include!("handlers.rs");
include!("pac.rs");
include!("tests.rs");
