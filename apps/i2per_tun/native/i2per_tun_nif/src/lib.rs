//! `i2per_tun_nif` — the Rust NIF that owns the Linux TUN device file
//! descriptor (spike for epiq `D3750BZ`).
//!
//! One resource object wraps one `/dev/net/tun` descriptor opened with
//! `TUNSETIFF` (`IFF_TUN | IFF_NO_PI`), kept **non-blocking**. Read readiness
//! is delivered to an Erlang process through `enif_select` with a custom
//! message, so no scheduler — regular or dirty — ever blocks on the device.
//!
//! Rust is the crash story the maintainer asked for on `D3750BZ`: every entry
//! point runs inside `catch_unwind`, so a panic in this crate surfaces as
//! `{error, nif_panic}` instead of undefined behaviour in the VM. That
//! containment only holds because the crate stays on the default unwind
//! panic strategy (see `Cargo.toml`).
//!
//! Spike grade, said plainly: this is the fd-mechanics probe, not the
//! production device layer. Every close path (destructor, stop callback) and
//! every fd user (read, write, arm) serialize on the device's `io_lock`, so a
//! syscall never lands on a closed — and possibly reused — descriptor. The
//! destructor no longer closes an fd a select may still be armed on: it
//! requests `ERL_NIF_SELECT_STOP` first and lets the stop callback own the
//! close, closing directly only when no select is active.
//!
//! An armed select keeps its resource alive until it is stopped (the runtime's
//! documented contract), so the arming process is monitored: if it exits
//! without calling `stop/1`, the resource's `down` callback tears the select
//! down and the fd is closed there instead of being pinned forever.

#![allow(non_snake_case)]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicI32, AtomicPtr, Ordering};
use std::sync::Mutex;

use libc::{c_char, c_int, c_uint, c_ulong, c_void};
// `enif_make_tuple!` is a #[macro_export] macro at the crate root, so it does
// not ride along with the `rustler_sys_api` glob.
use rustler_sys::enif_make_tuple;
use rustler_sys::rustler_sys_api::*;

// ---- Linux UAPI the libc crate does not carry (/usr/include/linux/if_tun.h) ----

const TUNSETIFF: c_ulong = 0x4004_54CA;
const IFF_TUN: i16 = 0x0001;
const IFF_NO_PI: i16 = 0x1000;
/// IFNAMSIZ: device-name buffer including the terminating NUL.
const IFNAMSIZ: usize = 16;
/// Generous single-read buffer: TUN delivers one IP packet per read, and the
/// spike does not assume an MTU.
const MAX_PKT: usize = 65_536;

/// `struct ifreq` as the TUNSETIFF ioctl needs it: 16-byte name, then the
/// 24-byte `ifr_ifru` union whose first member is the flags short.
#[repr(C)]
struct IfReq {
    name: [u8; IFNAMSIZ],
    flags: i16,
    pad: [u8; 22],
}

// ---- enif_select request flags and return bits, OTP 27/28 ----
//
// rustler_sys_api's hand-written constants predate the OTP 27 change that
// moved these, so they are re-declared here from the headers the NIF actually
// builds against: request flags from erl_drv_nif.h, return bits from
// erl_nif.h ("Return bits from enif_select").

const SEL_READ: ErlNifSelectFlags = 1; // ERL_NIF_SELECT_READ
const SEL_STOP: ErlNifSelectFlags = 4; // ERL_NIF_SELECT_STOP
const SEL_CUSTOM_MSG: ErlNifSelectFlags = 16; // ERL_NIF_SELECT_CUSTOM_MSG
const RET_STOP_CALLED: ErlNifSelectFlags = 1; // ERL_NIF_SELECT_STOP_CALLED
const RET_STOP_SCHEDULED: ErlNifSelectFlags = 2; // ERL_NIF_SELECT_STOP_SCHEDULED
const RET_INVALID_EVENT: ErlNifSelectFlags = 4;
const RET_FAILED: ErlNifSelectFlags = 8;
const RET_NOTSUP: ErlNifSelectFlags = 128;

// ---- resource ----

/// The TUN device behind one resource object. `io_lock` serializes the close
/// callbacks (which may run on a dirty scheduler) against every fd user: a
/// `read`/`write`/`arm` must never touch a descriptor that a close has
/// already handed back to the VM, where the next `open` can reuse the number.
/// `nif_stop` must not take the lock — `enif_select(SEL_STOP)` can invoke the
/// stop callback directly on its own thread, which would self-deadlock.
struct TunDev {
    fd: AtomicI32,
    io_lock: Mutex<()>,
    /// The monitor on the process the current select notification is armed
    /// for. A select keeps its resource alive until it is stopped, so without
    /// this a dying owner would pin the fd forever; the `down` callback breaks
    /// that. Guarded separately from `io_lock` (and always taken before it)
    /// because `down` may run while an arm holds `io_lock`.
    monitor: Mutex<Option<ErlNifMonitor>>,
}

static RES_TYPE: AtomicPtr<ErlNifResourceType> = AtomicPtr::new(std::ptr::null_mut());

fn res_type() -> *mut ErlNifResourceType {
    RES_TYPE.load(Ordering::Acquire)
}

/// `ErlNifEntry` as OTP 27/28 define it, 13 fields ending in `min_erts`.
/// rustler_sys's own struct predates `min_erts` (added in NIF API 2.14), and a
/// short entry struct would be read past by the VM — hence a local copy
/// instead.
#[repr(C)]
pub struct NifEntry {
    major: c_int,
    minor: c_int,
    name: *const c_char,
    num_of_funcs: c_int,
    funcs: *mut ErlNifFunc,
    load: Option<unsafe extern "C" fn(*mut ErlNifEnv, *mut *mut c_void, ERL_NIF_TERM) -> c_int>,
    reload: Option<unsafe extern "C" fn(*mut ErlNifEnv, *mut *mut c_void, ERL_NIF_TERM) -> c_int>,
    upgrade:
        Option<unsafe extern "C" fn(*mut ErlNifEnv, *mut *mut c_void, *mut *mut c_void, ERL_NIF_TERM) -> c_int>,
    unload: Option<unsafe extern "C" fn(*mut ErlNifEnv, *mut c_void)>,
    vm_variant: *const c_char,
    options: c_uint,
    sizeof_ErlNifResourceTypeInit: usize,
    min_erts: *const c_char,
}

// ---- NIF entry point ----

/// The symbol OTP's dynamic loader resolves (the `ERL_NIF_INIT` macro's
/// non-Windows, non-static expansion). `Box::leak` gives the entry a
/// `'static` funcs table; a plain static would need a manual `Sync` impl for
/// the raw pointers inside `ErlNifFunc`.
///
/// The entry's `name` is `i2per_tun_tun`, not this crate: OTP 26+ checks the
/// library name against the *calling module* — the one whose `on_load` runs
/// `erlang:load_nif/2` — and that module is the facade.
#[no_mangle]
pub extern "C" fn nif_init() -> *mut NifEntry {
    let funcs: &'static mut [ErlNifFunc; 6] = Box::leak(Box::new([
        ErlNifFunc {
            name: b"version\0".as_ptr() as *const c_char,
            arity: 0,
            function: nif_version,
            flags: 0,
        },
        ErlNifFunc {
            name: b"open\0".as_ptr() as *const c_char,
            arity: 1,
            function: nif_open,
            flags: 0,
        },
        ErlNifFunc {
            name: b"read\0".as_ptr() as *const c_char,
            arity: 1,
            function: nif_read,
            flags: 0,
        },
        ErlNifFunc {
            name: b"write\0".as_ptr() as *const c_char,
            arity: 2,
            function: nif_write,
            flags: 0,
        },
        ErlNifFunc {
            name: b"arm\0".as_ptr() as *const c_char,
            arity: 2,
            function: nif_arm,
            flags: 0,
        },
        ErlNifFunc {
            name: b"stop\0".as_ptr() as *const c_char,
            arity: 1,
            function: nif_stop,
            flags: 0,
        },
    ]));
    Box::into_raw(Box::new(NifEntry {
        major: 2,
        minor: 17,
        name: b"i2per_tun_tun\0".as_ptr() as *const c_char,
        num_of_funcs: funcs.len() as c_int,
        funcs: funcs.as_mut_ptr(),
        load: Some(nif_load),
        reload: None,
        upgrade: None,
        unload: None,
        vm_variant: b"beam.vanilla\0".as_ptr() as *const c_char,
        options: 1, // ERL_NIF_DIRTY_NIF_OPTION: this NIF may use dirty schedulers
        sizeof_ErlNifResourceTypeInit: std::mem::size_of::<ErlNifResourceTypeInit>(),
        min_erts: b"erts-14.0\0".as_ptr() as *const c_char,
    }))
}

/// `members: 2` = dtor + stop are used; `stop` is where `ERL_NIF_SELECT_STOP`
/// lands on this OTP line (the separate `select` member is gone in OTP 27+).
unsafe extern "C" fn nif_load(
    env: *mut ErlNifEnv,
    _priv_data: *mut *mut c_void,
    _load_info: ERL_NIF_TERM,
) -> c_int {
    let init = ErlNifResourceTypeInit {
        dtor: res_dtor as *const ErlNifResourceDtor,
        stop: res_stop as *const ErlNifResourceStop,
        down: res_down as *const ErlNifResourceDown,
        members: 3,
        dyncall: std::ptr::null(),
    };
    let ty = enif_open_resource_type_x(
        env,
        b"i2per_tun_dev\0".as_ptr() as *const c_char,
        &init,
        ErlNifResourceFlags::ERL_NIF_RT_CREATE,
        std::ptr::null_mut(),
    );
    if ty.is_null() {
        return -1;
    }
    RES_TYPE.store(ty as *mut ErlNifResourceType, Ordering::Release);
    0
}

// ---- lifecycle callbacks ----

/// Close the fd the way `enif_select` requires: stop the select first and let
/// the stop callback close, so the runtime can never deliver readiness for a
/// descriptor that was already reused. Callback-free: must not be called while
/// holding `io_lock` (the stop callback takes it). Idempotent through the
/// `fd.swap(-1)`.
unsafe fn stop_and_close(env: *mut ErlNifEnv, obj: *mut c_void, dev: &TunDev) {
    let fd = dev.fd.load(Ordering::Acquire);
    if fd >= 0 {
        let rc = enif_select(env, fd, SEL_STOP, obj as *const c_void, std::ptr::null(), 0);
        if rc & (RET_STOP_CALLED | RET_STOP_SCHEDULED) != 0 {
            // res_stop ran or will run and owns the close.
            return;
        }
    }
    // No active select (or a failed stop request): close directly.
    let _io = dev.io_lock.lock().unwrap();
    let fd = dev.fd.swap(-1, Ordering::AcqRel);
    if fd >= 0 {
        libc::close(fd);
    }
}

/// Forget the monitor on the armed recipient, if any. The lock is released
/// before `enif_demonitor_process` so no callback can run under it.
unsafe fn clear_monitor(env: *mut ErlNifEnv, obj: *mut c_void, dev: &TunDev) {
    let mon = dev.monitor.lock().unwrap().take();
    if let Some(mon) = mon {
        enif_demonitor_process(env, obj as *const c_void, &mon);
    }
}

/// GC close. Cancel any armed select before closing, so the runtime cannot
/// deliver readiness for a reused fd and the select teardown cannot race the
/// close.
unsafe extern "C" fn res_dtor(env: *mut ErlNifEnv, obj: *mut c_void) {
    let dev = &*(obj as *mut TunDev);
    clear_monitor(env, obj, dev);
    stop_and_close(env, obj, dev);
}

/// Stop delivery for `enif_select`. Runs on a dirty scheduler when the runtime
/// tears the select down (or synchronously from `enif_select(SEL_STOP)`); the
/// fd close happens here so a selected fd is never silently leaked.
unsafe extern "C" fn res_stop(
    env: *mut ErlNifEnv,
    obj: *mut c_void,
    _event: ErlNifEvent,
    _is_direct_call: c_int,
) {
    let dev = &*(obj as *mut TunDev);
    clear_monitor(env, obj, dev);
    let _io = dev.io_lock.lock().unwrap();
    let fd = dev.fd.swap(-1, Ordering::AcqRel);
    if fd >= 0 {
        libc::close(fd);
    }
}

/// The monitored recipient exited. The select keeps the resource (and so the
/// fd) alive until it is stopped, so a dead owner is exactly the case that
/// must tear it down; otherwise the interface stays claimed forever.
unsafe extern "C" fn res_down(
    env: *mut ErlNifEnv,
    obj: *mut c_void,
    _pid: *mut ErlNifPid,
    mon: *mut ErlNifMonitor,
) {
    let dev = &*(obj as *mut TunDev);
    let ours = {
        let mut slot = dev.monitor.lock().unwrap();
        match slot.as_ref() {
            // A down for a monitor an arm already replaced is stale: the
            // select now belongs to a newer recipient, so leave it alone.
            Some(stored) if enif_compare_monitors(stored, mon) == 0 => {
                *slot = None;
                true
            }
            _ => false,
        }
    };
    if ours {
        // Lock-free: enif_select(SEL_STOP) may run res_stop on this thread.
        stop_and_close(env, obj, dev);
    }
}

// ---- panic containment ----

/// Every exported entry point goes through here: a panic becomes
/// `{error, nif_panic}` rather than an abort inside the VM.
unsafe fn guard<F>(env: *mut ErlNifEnv, f: F) -> ERL_NIF_TERM
where
    F: FnOnce() -> ERL_NIF_TERM,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(term) => term,
        Err(_) => {
            let err = make_atom(env, "error");
            let atom = make_atom(env, "nif_panic");
            enif_make_tuple!(env, 2, err, atom)
        }
    }
}

// ---- term helpers ----

unsafe fn make_atom(env: *mut ErlNifEnv, name: &str) -> ERL_NIF_TERM {
    let c = std::ffi::CString::new(name).unwrap_or_default();
    enif_make_atom(env, c.as_ptr() as *const u8)
}

unsafe fn make_ok(env: *mut ErlNifEnv) -> ERL_NIF_TERM {
    make_atom(env, "ok")
}

unsafe fn make_error(env: *mut ErlNifEnv, reason: ERL_NIF_TERM) -> ERL_NIF_TERM {
    let err = make_atom(env, "error");
    enif_make_tuple!(env, 2, err, reason)
}

/// Map the C errno to an Erlang posix atom where a stable name exists, else
/// `{errno, N}`.
unsafe fn errno_term(env: *mut ErlNifEnv) -> ERL_NIF_TERM {
    let e = *libc::__errno_location();
    let name = match e {
        libc::EACCES => "eacces",
        libc::EPERM => "eperm",
        libc::EAGAIN => "eagain",
        libc::EBUSY => "ebusy",
        libc::EINVAL => "einval",
        libc::ENODEV => "enodev",
        libc::ENOENT => "enoent",
        libc::EMFILE | libc::ENFILE => "emfile",
        libc::ENXIO => "enxio",
        libc::ENOTTY => "enotty",
        _ => {
            let tag = make_atom(env, "errno");
            let n = enif_make_int(env, e);
            return make_error(env, enif_make_tuple!(env, 2, tag, n));
        }
    };
    make_error(env, make_atom(env, name))
}

// ---- resource access ----

/// The device behind a resource term, or `None` for junk (→ badarg).
unsafe fn dev_of(env: *mut ErlNifEnv, term: ERL_NIF_TERM) -> Option<*mut TunDev> {
    let ty = res_type();
    if ty.is_null() {
        return None;
    }
    let mut obj: *const c_void = std::ptr::null();
    if enif_get_resource(env, term, ty as *const ErlNifResourceType, &mut obj) == 0 {
        return None;
    }
    Some(obj as *mut TunDev)
}

unsafe fn live_fd(dev: &TunDev) -> Option<c_int> {
    let fd = dev.fd.load(Ordering::Acquire);
    if fd < 0 {
        None
    } else {
        Some(fd)
    }
}

// ---- exported functions ----

unsafe extern "C" fn nif_version(
    env: *mut ErlNifEnv,
    _argc: c_int,
    _argv: *const ERL_NIF_TERM,
) -> ERL_NIF_TERM {
    guard(env, || {
        let text = b"i2per_tun_nif 0.1.0 spike\0";
        let n = text.len() - 1;
        let mut term: ERL_NIF_TERM = 0;
        let out = enif_make_new_binary(env, n, &mut term);
        std::ptr::copy_nonoverlapping(text.as_ptr(), out, n);
        term
    })
}

/// `open(Name) -> {ok, Dev} | {error, Reason}`.
///
/// Opens `/dev/net/tun`, claims the interface `Name` with TUNSETIFF and leaves
/// it non-blocking. Needs CAP_NET_ADMIN; without it the errno surfaces as
/// `eacces`/`eperm` and the caller decides what a failed start means.
unsafe extern "C" fn nif_open(
    env: *mut ErlNifEnv,
    _argc: c_int,
    argv: *const ERL_NIF_TERM,
) -> ERL_NIF_TERM {
    guard(env, || {
        let mut name: ErlNifBinary = std::mem::zeroed();
        if enif_inspect_binary(env, *argv, &mut name) == 0 {
            return enif_make_badarg(env);
        }
        if name.size == 0 || name.size as usize >= IFNAMSIZ {
            return make_error(env, make_atom(env, "einval"));
        }

        let fd = libc::open(
            b"/dev/net/tun\0".as_ptr() as *const c_char,
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        );
        if fd < 0 {
            return errno_term(env);
        }

        let mut req = IfReq {
            name: [0; IFNAMSIZ],
            flags: IFF_TUN | IFF_NO_PI,
            pad: [0; 22],
        };
        std::ptr::copy_nonoverlapping(name.data, req.name.as_mut_ptr(), name.size);
        if libc::ioctl(fd, TUNSETIFF, &mut req as *mut IfReq) < 0 {
            // `close` overwrites errno, so keep the ioctl's for the report.
            let saved = *libc::__errno_location();
            libc::close(fd);
            *libc::__errno_location() = saved;
            return errno_term(env);
        }

        let ty = res_type();
        if ty.is_null() {
            libc::close(fd);
            return make_error(env, make_atom(env, "enoload"));
        }
        let obj = enif_alloc_resource(ty as *const ErlNifResourceType, std::mem::size_of::<TunDev>())
            as *mut TunDev;
        if obj.is_null() {
            libc::close(fd);
            return make_error(env, make_atom(env, "enomem"));
        }
        std::ptr::write(
            obj,
            TunDev {
                fd: AtomicI32::new(fd),
                io_lock: Mutex::new(()),
                monitor: Mutex::new(None),
            },
        );
        let term = enif_make_resource(env, obj as *const c_void);
        enif_release_resource(obj as *const c_void);
        let ok = make_atom(env, "ok");
        enif_make_tuple!(env, 2, ok, term)
    })
}

/// `read(Dev) -> {ok, Packet} | {error, Reason}`.
///
/// One TUN read, non-blocking: `eagain` simply means the queue drained and the
/// caller re-arms.
unsafe extern "C" fn nif_read(
    env: *mut ErlNifEnv,
    _argc: c_int,
    argv: *const ERL_NIF_TERM,
) -> ERL_NIF_TERM {
    guard(env, || {
        let Some(dev_ptr) = dev_of(env, *argv) else {
            return enif_make_badarg(env);
        };
        let dev = &*dev_ptr;
        // Held across the fd load and the syscall: a concurrent stop or GC
        // close must not close — and let the VM reuse — the number mid-read.
        let _io = dev.io_lock.lock().unwrap();
        let Some(fd) = live_fd(dev) else {
            return make_error(env, make_atom(env, "eclosed"));
        };
        let mut buf = [0u8; MAX_PKT];
        let n = libc::read(fd, buf.as_mut_ptr() as *mut c_void, buf.len());
        if n < 0 {
            return errno_term(env);
        }
        let n = n as usize;
        let mut term: ERL_NIF_TERM = 0;
        let out = enif_make_new_binary(env, n, &mut term);
        if n > 0 {
            std::ptr::copy_nonoverlapping(buf.as_ptr(), out, n);
        }
        let ok = make_atom(env, "ok");
        enif_make_tuple!(env, 2, ok, term)
    })
}

/// `write(Dev, Packet) -> ok | {error, Reason}`.
///
/// TUN writes are packet-atomic; a short write cannot carry half a packet, so
/// anything short of a full write is reported rather than retried here.
unsafe extern "C" fn nif_write(
    env: *mut ErlNifEnv,
    _argc: c_int,
    argv: *const ERL_NIF_TERM,
) -> ERL_NIF_TERM {
    guard(env, || {
        let Some(dev_ptr) = dev_of(env, *argv) else {
            return enif_make_badarg(env);
        };
        let dev = &*dev_ptr;
        let mut pkt: ErlNifBinary = std::mem::zeroed();
        if enif_inspect_binary(env, *argv.add(1), &mut pkt) == 0 {
            return enif_make_badarg(env);
        }
        // Same exclusion as read: the fd must still be ours when write runs.
        let _io = dev.io_lock.lock().unwrap();
        let Some(fd) = live_fd(dev) else {
            return make_error(env, make_atom(env, "eclosed"));
        };
        let n = libc::write(fd, pkt.data as *const c_void, pkt.size);
        if n < 0 {
            return errno_term(env);
        }
        if n as usize != pkt.size {
            return make_error(env, make_atom(env, "eshortwrite"));
        }
        make_ok(env)
    })
}

/// `arm(Dev, Pid) -> ok | {error, Reason}`.
///
/// Arms one read-readiness notification: when the fd becomes readable, the
/// runtime sends `Pid` the custom message `{i2per_tun_ready, Dev}`. One shot
/// per call — the Erlang side re-arms after draining.
unsafe extern "C" fn nif_arm(
    env: *mut ErlNifEnv,
    _argc: c_int,
    argv: *const ERL_NIF_TERM,
) -> ERL_NIF_TERM {
    guard(env, || {
        let Some(dev_ptr) = dev_of(env, *argv) else {
            return enif_make_badarg(env);
        };
        let mut pid: ErlNifPid = std::mem::zeroed();
        if enif_get_local_pid(env, *argv.add(1), &mut pid) == 0 {
            return enif_make_badarg(env);
        }
        // A select keeps its resource alive until it is stopped, so a
        // recipient that dies without calling stop/1 would pin the fd forever.
        // Monitor it and let res_down tear the select down. The monitor lock is
        // held across the arm so a down cannot close the fd between
        // registering the monitor and selecting on it.
        let dev = &*dev_ptr;
        let mut mon_slot = dev.monitor.lock().unwrap();
        if let Some(old) = mon_slot.take() {
            enif_demonitor_process(env, dev_ptr as *const c_void, &old);
        }
        let mut mon: ErlNifMonitor = std::mem::zeroed();
        let dead = enif_monitor_process(env, dev_ptr as *const c_void, &pid, &mut mon) > 0;
        if !dead {
            *mon_slot = Some(mon);
        } else {
            drop(mon_slot);
            // Already gone: no down callback will come, so stop the select and
            // report the device closed instead of leaking it.
            stop_and_close(env, dev_ptr as *mut c_void, dev);
            return make_error(env, make_atom(env, "eclosed"));
        }

        // Same exclusion as read/write: the fd must still be ours when
        // enif_select registers it. Holding the lock across the call is safe
        // here — in READ mode enif_select never invokes this resource's stop
        // callback directly (that is SEL_STOP's path, which arm never passes).
        let _io = dev.io_lock.lock().unwrap();
        let Some(fd) = live_fd(dev) else {
            return make_error(env, make_atom(env, "eclosed"));
        };

        // The message is built in the calling env; with SEL_CUSTOM_MSG the
        // runtime copies it when it fires, so nothing here outlives the call.
        let res_term = enif_make_resource(env, dev_ptr as *const c_void);
        let tag = make_atom(env, "i2per_tun_ready");
        let msg = enif_make_tuple!(env, 2, tag, res_term);
        let rc = enif_select(
            env,
            fd,
            SEL_READ | SEL_CUSTOM_MSG,
            dev_ptr as *const c_void,
            &pid,
            msg,
        );
        drop(_io);
        drop(mon_slot);
        if rc == 0 {
            make_ok(env)
        } else if rc & (RET_INVALID_EVENT | RET_FAILED | RET_NOTSUP) != 0 {
            make_error(env, make_atom(env, "eselect"))
        } else {
            // STOP_CALLED / STOP_SCHEDULED mean the fd was already being torn
            // down; the caller sees a closed device on its next read.
            make_error(env, make_atom(env, "eclosed"))
        }
    })
}

/// `stop(Dev) -> ok | {error, Reason}`.
///
/// Requests the select stop; the actual close happens in the stop callback,
/// possibly deferred to a dirty scheduler. Lock-free by design: the stop
/// request may invoke the stop callback (a lock holder) on this very thread.
unsafe extern "C" fn nif_stop(
    env: *mut ErlNifEnv,
    _argc: c_int,
    argv: *const ERL_NIF_TERM,
) -> ERL_NIF_TERM {
    guard(env, || {
        let Some(dev_ptr) = dev_of(env, *argv) else {
            return enif_make_badarg(env);
        };
        let dev = &*dev_ptr;
        let Some(fd) = live_fd(dev) else {
            return make_ok(env); // already closed
        };
        let rc = enif_select(
            env,
            fd,
            SEL_STOP,
            dev_ptr as *const c_void,
            std::ptr::null(),
            0,
        );
        if rc & (RET_FAILED | RET_NOTSUP) != 0 {
            make_error(env, make_atom(env, "eselect"))
        } else {
            make_ok(env)
        }
    })
}
