use std::{env, mem, process};

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::{c_char, CString};
use std::mem::size_of;

use std::sync::{Arc, OnceLock, RwLock};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use aya::{Btf, Ebpf, EbpfLoader, include_bytes_aligned};

use aya::maps::{AsyncPerfEventArray, RingBuf, IterableMap};
use aya::maps::MapData;
use bytes::BytesMut;
use aya::programs::{FExit, KProbe, TracePoint, UProbe};
use aya::programs::fexit::FExitLinkId;
use aya::programs::kprobe::KProbeLinkId;
use aya::programs::trace_point::TracePointLinkId;
use aya_log::EbpfLogger;
use libloading::{Library, Symbol};
use log::{debug, error, info, warn};

use nix::libc;
use nix::libc::RLIM_INFINITY;
use nix::sys::resource::{Resource, setrlimit};
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;

use tokio::io::unix::AsyncFd;
use tokio::task;

use ebpf_common::{EbpfEvent, UID_KEY_TAG, ALLOW_ALL_KEY,
                  VAL_ZYGOTE, BIT_INJECT, BIT_LOAD_PRIMARY, BIT_UMOUNT, VAL_ALLOW_ALL,
                  VAL_UMOUNT_ALL, is_umount_eligible_uid,
                  BIT_NATIVE_ARMED, BIT_NATIVE_INJECT, NATIVE_ARMED_KEY,
                  fnv1a_comm, native_hash_key,
                  TELEM_ZYGOTE_FORK, TELEM_TP_HIT, TELEM_TP_SKIP_UID,
                  TELEM_TP_SKIP_NESTED, TELEM_UPROBE_HIT, TELEM_NATIVE_EXEC_HIT,
                  TELEM_EMIT_FAIL, TELEM_KERNEL_BUCKET_BASE,
                  child_stop_ms, e2e_latency_bucket};
use common::zn_manifest::{self, RuntimeZnEntry, ZnSelector};

use common::circuit::CircuitBreaker;
use crate::{loader, symbols};
use crate::loader::BridgeConfig;
use crate::symbols::ArgCounter;


include!("state.rs");
include!("ebpf_setup.rs");
include!("scope_cache.rs");
include!("zygote_watch.rs");
include!("broker.rs");
include!("hotreload.rs");
include!("engines.rs");
include!("fexit.rs");
include!("tests.rs");
