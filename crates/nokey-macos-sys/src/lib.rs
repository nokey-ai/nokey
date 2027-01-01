#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fmt;
use std::ptr::NonNull;
use std::sync::Arc;
use std::time::Duration;

pub mod ffi {
    use std::ffi::{c_char, c_int, c_void};

    pub type OSStatus = i32;
    pub type UInt32 = u32;

    pub const ERR_SEC_SUCCESS: OSStatus = 0;
    pub const ERR_SEC_UNIMPLEMENTED: OSStatus = -4;
    pub const ERR_SEC_PARAM: OSStatus = -50;
    pub const ERR_SEC_ALLOCATE: OSStatus = -108;
    pub const ERR_SEC_NOT_AVAILABLE: OSStatus = -25291;
    pub const ERR_SEC_AUTH_FAILED: OSStatus = -25293;
    pub const ERR_SEC_DUPLICATE_ITEM: OSStatus = -25299;
    pub const ERR_SEC_ITEM_NOT_FOUND: OSStatus = -25300;
    pub const ERR_SEC_INTERACTION_NOT_ALLOWED: OSStatus = -25308;
    pub const ERR_SEC_DECODE: OSStatus = -26275;
    pub const ERR_SEC_NO_SUCH_KEYCHAIN: OSStatus = -25294;
    pub const ERR_SEC_NO_ACCESS_FOR_ITEM: OSStatus = -25243;
    pub const ERR_SEC_BUFFER_TOO_SMALL: OSStatus = -25301;
    pub const ERR_SEC_CS_UNSIGNED: OSStatus = -67062;

    pub const NKH_TRUST_LEAVE: c_int = 0;
    pub const NKH_TRUST_LACKS: c_int = 1;
    pub const NKH_TRUST_HAS: c_int = 2;

    pub const NK_SYNC_DEFAULT: c_int = 0;
    pub const NK_SYNC_ANY: c_int = 1;
    pub const NK_SYNC_YES: c_int = 2;
    pub const NK_SYNC_NO: c_int = 3;

    pub const NK_ACCESSIBLE_DEFAULT: c_int = 0;
    pub const NK_ACCESSIBLE_WHEN_UNLOCKED: c_int = 1;
    pub const NK_ACCESSIBLE_AFTER_FIRST_UNLOCK: c_int = 2;
    pub const NK_ACCESSIBLE_ALWAYS: c_int = 3;
    pub const NK_ACCESSIBLE_WHEN_PASSCODE_SET_DEVICE_ONLY: c_int = 4;
    pub const NK_ACCESSIBLE_WHEN_UNLOCKED_DEVICE_ONLY: c_int = 5;
    pub const NK_ACCESSIBLE_AFTER_FIRST_UNLOCK_DEVICE_ONLY: c_int = 6;
    pub const NK_ACCESSIBLE_ALWAYS_DEVICE_ONLY: c_int = 7;

    pub const NK_TRUST_NONE: c_int = 0;
    pub const NK_TRUST_SELF: c_int = 1;
    pub const NK_TRUST_EMPTY: c_int = 2;

    pub const NK_LA_SUCCESS: c_int = 0;
    pub const NK_LA_ERROR_TIMEOUT: c_int = -9999;

    pub const NK_LA_POLICY_DEVICE_OWNER_AUTH: c_int = 2;
    pub const NK_LA_POLICY_DEVICE_OWNER_AUTH_BIOMETRICS: c_int = 1;
    pub const NK_LA_POLICY_BIOMETRICS_OR_COMPANION: c_int = 3;
    pub const NK_LA_POLICY_COMPANION: c_int = 4;

    pub const NK_LA_ERROR_AUTHENTICATION_FAILED: c_int = -1;
    pub const NK_LA_ERROR_USER_CANCEL: c_int = -2;
    pub const NK_LA_ERROR_USER_FALLBACK: c_int = -3;
    pub const NK_LA_ERROR_SYSTEM_CANCEL: c_int = -4;
    pub const NK_LA_ERROR_PASSCODE_NOT_SET: c_int = -5;
    pub const NK_LA_ERROR_BIOMETRY_NOT_AVAILABLE: c_int = -6;
    pub const NK_LA_ERROR_BIOMETRY_NOT_ENROLLED: c_int = -7;
    pub const NK_LA_ERROR_BIOMETRY_LOCKOUT: c_int = -8;
    pub const NK_LA_ERROR_APP_CANCEL: c_int = -9;
    pub const NK_LA_ERROR_INVALID_CONTEXT: c_int = -10;
    pub const NK_LA_ERROR_COMPANION_NOT_AVAILABLE: c_int = -11;
    pub const NK_LA_ERROR_BIOMETRY_NOT_PAIRED: c_int = -12;
    pub const NK_LA_ERROR_BIOMETRY_DISCONNECTED: c_int = -13;
    pub const NK_LA_ERROR_INVALID_DIMENSIONS: c_int = -14;
    pub const NK_LA_ERROR_NOT_INTERACTIVE: c_int = -1004;

    #[repr(C)]
    pub struct nk_la_context_t {
        _private: [u8; 0],
    }

    unsafe extern "C" {
        pub fn syslog(priority: c_int, format: *const c_char, ...);

        pub fn nk_zero_mem(ptr: *mut c_void, len: usize);
        pub fn nk_free_bytes(ptr: *mut c_void, len: usize);
        pub fn nk_free_keychain_content(data: *mut c_void, len: UInt32);
        pub fn nk_free_string(ptr: *mut c_char);
        pub fn nk_free_string_list(list: *mut *mut c_char, count: usize);
        pub fn nk_osstatus_message(status: OSStatus, out: *mut c_char, out_len: usize) -> c_int;

        pub fn nk_self_cdhash(out: *mut c_char, has_cert: *mut c_int) -> OSStatus;
        pub fn nk_read_if_created_by(
            kc_path: *const c_char,
            svc: *const c_char,
            acct: *const c_char,
            creator: *const c_char,
            trusted: *mut c_int,
            data: *mut *mut c_void,
            len: *mut UInt32,
        ) -> OSStatus;
        pub fn nk_login_keychain_path(out: *mut c_char, out_len: usize) -> c_int;
        pub fn nk_partition_status(
            kc_path: *const c_char,
            svc: *const c_char,
            acct: *const c_char,
            pid: *const c_char,
            missing: *mut c_int,
        ) -> OSStatus;
        pub fn nk_partition_list(
            kc_path: *const c_char,
            svc: *const c_char,
            acct: *const c_char,
            out: *mut c_char,
            out_len: usize,
        ) -> OSStatus;
        pub fn nk_add_partition(
            kc_path: *const c_char,
            svc: *const c_char,
            acct: *const c_char,
            pids: *const c_char,
            pw: *const c_void,
            pw_len: UInt32,
        ) -> OSStatus;
        pub fn nk_login_password(
            svc: *const c_char,
            acct: *const c_char,
            data: *mut *mut c_void,
            len: *mut UInt32,
        ) -> OSStatus;
        pub fn nk_read_noninteractive(
            kc_path: *const c_char,
            svc: *const c_char,
            acct: *const c_char,
        ) -> OSStatus;

        pub fn nkh_available() -> c_int;
        pub fn nkh_canonical(text: *const c_char, out: *mut c_char, out_len: usize) -> OSStatus;
        pub fn nkh_self_requirement(out: *mut c_char, out_len: usize) -> OSStatus;
        pub fn nkh_self_meets(text: *const c_char, meets: *mut c_int) -> OSStatus;
        pub fn nkh_trust_status(
            kc_path: *const c_char,
            svc: *const c_char,
            acct: *const c_char,
            self_req: *const c_char,
            want_req: *const c_char,
            state: *mut c_int,
        ) -> OSStatus;
        pub fn nkh_read(
            kc_path: *const c_char,
            svc: *const c_char,
            acct: *const c_char,
            data: *mut *mut c_void,
            len: *mut UInt32,
        ) -> OSStatus;
        pub fn nkh_add(
            kc_path: *const c_char,
            svc: *const c_char,
            acct: *const c_char,
            label: *const c_char,
            value: *const c_void,
            value_len: UInt32,
            requirement: *const c_char,
        ) -> OSStatus;
        pub fn nkh_delete(
            kc_path: *const c_char,
            svc: *const c_char,
            acct: *const c_char,
        ) -> OSStatus;
        pub fn nkh_unlock(kc_path: *const c_char, pw: *const c_void, pw_len: UInt32) -> OSStatus;

        pub fn nk_keychain_unlocked(path: *const c_char, unlocked_out: *mut c_int) -> OSStatus;
        pub fn nk_keychain_status(path: *const c_char) -> OSStatus;
        pub fn nk_keychain_create(
            path: *const c_char,
            pw: *const c_void,
            pw_len: UInt32,
            prompt_user: c_int,
        ) -> OSStatus;
        pub fn nk_keychain_unlock(
            path: *const c_char,
            pw: *const c_void,
            pw_len: UInt32,
        ) -> OSStatus;
        pub fn nk_keychain_lock(path: *const c_char) -> OSStatus;
        pub fn nk_keychain_delete(path: *const c_char) -> OSStatus;

        pub fn nk_item_get(
            kc_path: *const c_char,
            svc: *const c_char,
            acct: *const c_char,
            return_data: c_int,
            data_out: *mut *mut c_void,
            data_len_out: *mut UInt32,
            label_out: *mut *mut c_char,
            desc_out: *mut *mut c_char,
        ) -> OSStatus;
        pub fn nk_item_set(
            kc_path: *const c_char,
            svc: *const c_char,
            acct: *const c_char,
            label: *const c_char,
            desc: *const c_char,
            data: *const c_void,
            data_len: UInt32,
            synchronizable: c_int,
            accessible: c_int,
            trust_mode: c_int,
        ) -> OSStatus;
        pub fn nk_item_delete(
            kc_path: *const c_char,
            svc: *const c_char,
            acct: *const c_char,
        ) -> OSStatus;
        pub fn nk_item_list(
            kc_path: *const c_char,
            svc: *const c_char,
            accounts_out: *mut *mut *mut c_char,
            count_out: *mut usize,
        ) -> OSStatus;

        pub fn nk_la_context_new() -> *mut nk_la_context_t;
        pub fn nk_la_context_free(ctx: *mut nk_la_context_t);
        pub fn nk_la_invalidate(ctx: *mut nk_la_context_t);
        pub fn nk_la_can_evaluate(ctx: *mut nk_la_context_t, policy: c_int) -> c_int;
        pub fn nk_la_evaluate(
            ctx: *mut nk_la_context_t,
            policy: c_int,
            reason: *const c_char,
            timeout_ms: i64,
        ) -> c_int;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacOsError {
    pub status: i32,
    pub message: String,
}

impl MacOsError {
    pub fn new(status: i32, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn from_status(status: i32) -> Self {
        let msg = osstatus_message(status);
        Self {
            status,
            message: if msg.is_empty() {
                format!("OSStatus {status}")
            } else {
                format!("{msg} ({status})")
            },
        }
    }

    pub fn is_not_found(&self) -> bool {
        self.status == ffi::ERR_SEC_ITEM_NOT_FOUND
    }

    pub fn is_no_such_keychain(&self) -> bool {
        self.status == ffi::ERR_SEC_NO_SUCH_KEYCHAIN
    }

    pub fn is_duplicate_item(&self) -> bool {
        self.status == ffi::ERR_SEC_DUPLICATE_ITEM
    }

    pub fn is_interaction_not_allowed(&self) -> bool {
        self.status == ffi::ERR_SEC_INTERACTION_NOT_ALLOWED
    }

    pub fn is_auth_failed(&self) -> bool {
        self.status == ffi::ERR_SEC_AUTH_FAILED
    }

    pub fn is_unsigned(&self) -> bool {
        self.status == ffi::ERR_SEC_CS_UNSIGNED
    }
}

impl fmt::Display for MacOsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for MacOsError {}

pub fn osstatus_message(status: i32) -> String {
    let mut buf = [0u8; 512];
    // SAFETY: buf is a valid writable buffer of length 512.
    let ok =
        unsafe { ffi::nk_osstatus_message(status, buf.as_mut_ptr().cast::<c_char>(), buf.len()) };
    if ok == 0 {
        return String::new();
    }
    // SAFETY: nk_osstatus_message NUL-terminates buf on success.
    unsafe { CStr::from_ptr(buf.as_ptr().cast::<c_char>()) }
        .to_string_lossy()
        .into_owned()
}

fn to_cstring(s: &str) -> Result<CString, MacOsError> {
    CString::new(s)
        .map_err(|_| MacOsError::new(ffi::ERR_SEC_PARAM, "string contains interior NUL byte"))
}

fn opt_cstring(s: Option<&str>) -> Result<Option<CString>, MacOsError> {
    s.map(to_cstring).transpose()
}

fn opt_cptr(s: &Option<CString>) -> *const c_char {
    s.as_ref().map_or(std::ptr::null(), |c| c.as_ptr())
}

fn slice_ptr_len(bytes: &[u8]) -> Result<(*const c_void, u32), MacOsError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| MacOsError::new(ffi::ERR_SEC_PARAM, "buffer exceeds UInt32 length"))?;
    let ptr = if bytes.is_empty() {
        std::ptr::null()
    } else {
        bytes.as_ptr().cast::<c_void>()
    };
    Ok((ptr, len))
}

fn check_status(status: ffi::OSStatus) -> Result<(), MacOsError> {
    if status == ffi::ERR_SEC_SUCCESS {
        Ok(())
    } else {
        Err(MacOsError::from_status(status))
    }
}

pub fn keychain_unlocked(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let Ok(c_path) = to_cstring(path) else {
        return false;
    };
    let mut unlocked: c_int = 0;
    // SAFETY: c_path is a valid NUL-terminated C string and unlocked is a valid out-pointer.
    let s = unsafe { ffi::nk_keychain_unlocked(c_path.as_ptr(), &mut unlocked) };
    s == ffi::ERR_SEC_SUCCESS && unlocked != 0
}

pub fn keychain_status(path: &str) -> Result<(), MacOsError> {
    let c_path = to_cstring(path)?;
    // SAFETY: c_path is a valid NUL-terminated C string.
    let s = unsafe { ffi::nk_keychain_status(c_path.as_ptr()) };
    check_status(s)
}

pub fn keychain_create(path: &str, password: Option<&[u8]>) -> Result<(), MacOsError> {
    let c_path = to_cstring(path)?;
    let (pw_ptr, pw_len, prompt_user) = match password {
        Some(pw) => {
            let (ptr, len) = slice_ptr_len(pw)?;
            (ptr, len, 0)
        }
        None => (std::ptr::null(), 0, 1),
    };
    // SAFETY: c_path is NUL-terminated and pw_ptr/pw_len refer to a valid slice or NULL.
    let s = unsafe { ffi::nk_keychain_create(c_path.as_ptr(), pw_ptr, pw_len, prompt_user) };
    check_status(s)
}

pub fn keychain_unlock(path: &str, password: &[u8]) -> Result<(), MacOsError> {
    let c_path = to_cstring(path)?;
    let (pw_ptr, pw_len) = slice_ptr_len(password)?;
    // SAFETY: c_path is NUL-terminated and pw_ptr/pw_len refer to a valid slice.
    let s = unsafe { ffi::nk_keychain_unlock(c_path.as_ptr(), pw_ptr, pw_len) };
    check_status(s)
}

pub fn keychain_lock(path: &str) -> Result<(), MacOsError> {
    let c_path = to_cstring(path)?;
    // SAFETY: c_path is NUL-terminated.
    let s = unsafe { ffi::nk_keychain_lock(c_path.as_ptr()) };
    check_status(s)
}

pub fn keychain_delete(path: &str) -> Result<(), MacOsError> {
    let c_path = to_cstring(path)?;
    // SAFETY: c_path is NUL-terminated.
    let s = unsafe { ffi::nk_keychain_delete(c_path.as_ptr()) };
    check_status(s)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Synchronizable {
    #[default]
    Default = 0,
    Any = 1,
    Yes = 2,
    No = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Accessible {
    #[default]
    Default = 0,
    WhenUnlocked = 1,
    AfterFirstUnlock = 2,
    Always = 3,
    WhenPasscodeSetThisDeviceOnly = 4,
    WhenUnlockedThisDeviceOnly = 5,
    AfterFirstUnlockThisDeviceOnly = 6,
    AlwaysThisDeviceOnly = 7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrustMode {
    None = 0,
    #[default]
    SelfOnly = 1,
    Empty = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeychainItem {
    pub account: String,
    pub data: Vec<u8>,
    pub label: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct KeychainItemWrite<'a> {
    pub keychain_path: Option<&'a str>,
    pub service: &'a str,
    pub account: &'a str,
    pub label: Option<&'a str>,
    pub description: Option<&'a str>,
    pub data: &'a [u8],
    pub synchronizable: Synchronizable,
    pub accessible: Accessible,
    pub trust_mode: TrustMode,
}

fn get_item_inner(
    keychain_path: Option<&str>,
    service: &str,
    account: &str,
    return_data: bool,
) -> Result<KeychainItem, MacOsError> {
    let c_kc = opt_cstring(keychain_path)?;
    let c_svc = to_cstring(service)?;
    let c_acct = to_cstring(account)?;

    let mut data_ptr: *mut c_void = std::ptr::null_mut();
    let mut data_len: u32 = 0;
    let mut label_ptr: *mut c_char = std::ptr::null_mut();
    let mut desc_ptr: *mut c_char = std::ptr::null_mut();

    // SAFETY: All input strings are NUL-terminated or NULL; out-pointers are valid.
    let s = unsafe {
        ffi::nk_item_get(
            opt_cptr(&c_kc),
            c_svc.as_ptr(),
            c_acct.as_ptr(),
            if return_data { 1 } else { 0 },
            if return_data {
                &mut data_ptr
            } else {
                std::ptr::null_mut()
            },
            if return_data {
                &mut data_len
            } else {
                std::ptr::null_mut()
            },
            &mut label_ptr,
            &mut desc_ptr,
        )
    };

    let data = if !data_ptr.is_null() {
        // SAFETY: nk_item_get allocated data_ptr of size data_len; nk_free_bytes zeroes and frees it.
        let vec = unsafe { std::slice::from_raw_parts(data_ptr.cast::<u8>(), data_len as usize) }
            .to_vec();
        unsafe { ffi::nk_free_bytes(data_ptr, data_len as usize) };
        vec
    } else {
        Vec::new()
    };

    let label = if !label_ptr.is_null() {
        // SAFETY: label_ptr was allocated by nk_item_get and is NUL-terminated.
        let s = unsafe { CStr::from_ptr(label_ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { ffi::nk_free_string(label_ptr) };
        Some(s)
    } else {
        None
    };

    let description = if !desc_ptr.is_null() {
        // SAFETY: desc_ptr was allocated by nk_item_get and is NUL-terminated.
        let s = unsafe { CStr::from_ptr(desc_ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { ffi::nk_free_string(desc_ptr) };
        Some(s)
    } else {
        None
    };

    check_status(s)?;
    Ok(KeychainItem {
        account: account.to_string(),
        data,
        label,
        description,
    })
}

pub fn get_item(
    keychain_path: Option<&str>,
    service: &str,
    account: &str,
) -> Result<KeychainItem, MacOsError> {
    get_item_inner(keychain_path, service, account, true)
}

pub fn get_item_metadata(
    keychain_path: Option<&str>,
    service: &str,
    account: &str,
) -> Result<KeychainItem, MacOsError> {
    get_item_inner(keychain_path, service, account, false)
}

pub fn set_item(item: &KeychainItemWrite<'_>) -> Result<(), MacOsError> {
    let c_kc = opt_cstring(item.keychain_path)?;
    let c_svc = to_cstring(item.service)?;
    let c_acct = to_cstring(item.account)?;
    let c_label = opt_cstring(item.label)?;
    let c_desc = opt_cstring(item.description)?;
    let (data_ptr, data_len) = slice_ptr_len(item.data)?;

    // SAFETY: All C strings are valid or NULL, and data_ptr/data_len cover item.data.
    let s = unsafe {
        ffi::nk_item_set(
            opt_cptr(&c_kc),
            c_svc.as_ptr(),
            c_acct.as_ptr(),
            opt_cptr(&c_label),
            opt_cptr(&c_desc),
            data_ptr,
            data_len,
            item.synchronizable as c_int,
            item.accessible as c_int,
            item.trust_mode as c_int,
        )
    };
    check_status(s)
}

pub fn delete_item(
    keychain_path: Option<&str>,
    service: &str,
    account: &str,
) -> Result<(), MacOsError> {
    let c_kc = opt_cstring(keychain_path)?;
    let c_svc = to_cstring(service)?;
    let c_acct = to_cstring(account)?;
    // SAFETY: Input pointers are valid NUL-terminated C strings or NULL.
    let s = unsafe { ffi::nk_item_delete(opt_cptr(&c_kc), c_svc.as_ptr(), c_acct.as_ptr()) };
    check_status(s)
}

pub fn list_accounts(
    keychain_path: Option<&str>,
    service: &str,
) -> Result<Vec<String>, MacOsError> {
    let c_kc = opt_cstring(keychain_path)?;
    let c_svc = to_cstring(service)?;
    let mut accounts_ptr: *mut *mut c_char = std::ptr::null_mut();
    let mut count: usize = 0;

    // SAFETY: Input pointers are valid and out-pointers are valid.
    let s = unsafe {
        ffi::nk_item_list(
            opt_cptr(&c_kc),
            c_svc.as_ptr(),
            &mut accounts_ptr,
            &mut count,
        )
    };

    if s == ffi::ERR_SEC_NO_SUCH_KEYCHAIN || s == ffi::ERR_SEC_ITEM_NOT_FOUND {
        if !accounts_ptr.is_null() {
            // SAFETY: Allocated by nk_item_list.
            unsafe { ffi::nk_free_string_list(accounts_ptr, count) };
        }
        return Ok(Vec::new());
    }

    if s != ffi::ERR_SEC_SUCCESS {
        if !accounts_ptr.is_null() {
            // SAFETY: Allocated by nk_item_list.
            unsafe { ffi::nk_free_string_list(accounts_ptr, count) };
        }
        return Err(MacOsError::from_status(s));
    }

    if accounts_ptr.is_null() || count == 0 {
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity(count);
    // SAFETY: accounts_ptr points to `count` NUL-terminated C strings allocated by nk_item_list.
    unsafe {
        let slice = std::slice::from_raw_parts(accounts_ptr, count);
        for &ptr in slice {
            if !ptr.is_null() {
                out.push(CStr::from_ptr(ptr).to_string_lossy().into_owned());
            }
        }
        ffi::nk_free_string_list(accounts_ptr, count);
    }
    Ok(out)
}

// ---- buildtrust ----

pub fn self_cdhash() -> Result<(String, bool), MacOsError> {
    let mut out = [0u8; 41];
    let mut has_cert: c_int = 0;
    // SAFETY: out has 41 bytes and has_cert is a valid out-pointer.
    let s = unsafe { ffi::nk_self_cdhash(out.as_mut_ptr().cast::<c_char>(), &mut has_cert) };
    check_status(s)?;
    // SAFETY: nk_self_cdhash NUL-terminates out on success.
    let hex = unsafe { CStr::from_ptr(out.as_ptr().cast::<c_char>()) }
        .to_string_lossy()
        .into_owned();
    Ok((hex, has_cert != 0))
}

/// Reads an item if `creator` is the partition ID macOS gave it at creation.
/// Returns `None`, without asking the user, if something else created it.
pub fn read_if_created_by(
    keychain_path: &str,
    service: &str,
    account: &str,
    creator: &str,
) -> Result<Option<Vec<u8>>, MacOsError> {
    let c_kc = to_cstring(keychain_path)?;
    let c_svc = to_cstring(service)?;
    let c_acct = to_cstring(account)?;
    let c_creator = to_cstring(creator)?;
    let mut trusted: c_int = 0;
    let mut data: *mut c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    // SAFETY: All C strings and out-pointers are valid.
    let s = unsafe {
        ffi::nk_read_if_created_by(
            c_kc.as_ptr(),
            c_svc.as_ptr(),
            c_acct.as_ptr(),
            c_creator.as_ptr(),
            &mut trusted,
            &mut data,
            &mut len,
        )
    };
    let mut out = Vec::new();
    if !data.is_null() {
        if s == ffi::ERR_SEC_SUCCESS {
            // SAFETY: on success data points to len bytes.
            out = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len as usize) }.to_vec();
        }
        // SAFETY: Returned by SecKeychainItemCopyContent and not used again.
        unsafe { ffi::nk_free_keychain_content(data, len) };
    }
    check_status(s)?;
    Ok((trusted != 0).then_some(out))
}

/// Writes `message` to the system log with syslog(3). `priority` is the
/// facility and severity. syslog(3) does not report whether it was logged; the
/// only error is a `message` that contains a NUL byte.
pub fn system_log(priority: i32, message: &str) -> Result<(), std::ffi::NulError> {
    let message = CString::new(message)?;
    // SAFETY: both strings are NUL-terminated and outlive the call, and the
    // constant format takes exactly the one string argument.
    unsafe { ffi::syslog(priority, c"%s".as_ptr(), message.as_ptr()) };
    Ok(())
}

/// Returns the login keychain's path from the account database, not `$HOME`.
pub fn login_keychain_path() -> Option<String> {
    let mut buf = vec![0u8; 4096];
    // SAFETY: buf is valid for its length and NUL-terminated on success.
    unsafe {
        if ffi::nk_login_keychain_path(buf.as_mut_ptr().cast::<c_char>(), buf.len()) == 0 {
            return None;
        }
        CStr::from_ptr(buf.as_ptr().cast::<c_char>())
            .to_str()
            .ok()
            .map(str::to_string)
    }
}

pub fn partition_missing(
    keychain_path: &str,
    service: &str,
    account: &str,
    partition: &str,
) -> Result<bool, MacOsError> {
    let c_kc = to_cstring(keychain_path)?;
    let c_svc = to_cstring(service)?;
    let c_acct = to_cstring(account)?;
    let c_pid = to_cstring(partition)?;
    let mut missing: c_int = 0;
    // SAFETY: All C strings and out-pointer are valid.
    let s = unsafe {
        ffi::nk_partition_status(
            c_kc.as_ptr(),
            c_svc.as_ptr(),
            c_acct.as_ptr(),
            c_pid.as_ptr(),
            &mut missing,
        )
    };
    check_status(s)?;
    Ok(missing != 0)
}

pub fn partition_list(
    keychain_path: &str,
    service: &str,
    account: &str,
) -> Result<Vec<String>, MacOsError> {
    let c_kc = to_cstring(keychain_path)?;
    let c_svc = to_cstring(service)?;
    let c_acct = to_cstring(account)?;
    let mut buf = vec![0u8; 8192];
    // SAFETY: All C strings and buffer are valid.
    let s = unsafe {
        ffi::nk_partition_list(
            c_kc.as_ptr(),
            c_svc.as_ptr(),
            c_acct.as_ptr(),
            buf.as_mut_ptr().cast::<c_char>(),
            buf.len(),
        )
    };
    check_status(s)?;
    // SAFETY: nk_partition_list NUL-terminates buf on success.
    let joined = unsafe { CStr::from_ptr(buf.as_ptr().cast::<c_char>()) }.to_string_lossy();
    if joined.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(joined.split(',').map(str::to_string).collect())
    }
}

pub fn add_partition(
    keychain_path: &str,
    service: &str,
    account: &str,
    partitions: &str,
    password: &[u8],
) -> Result<(), MacOsError> {
    let c_kc = to_cstring(keychain_path)?;
    let c_svc = to_cstring(service)?;
    let c_acct = to_cstring(account)?;
    let c_pids = to_cstring(partitions)?;
    let (pw_ptr, pw_len) = slice_ptr_len(password)?;
    // SAFETY: All C strings and pw_ptr/pw_len are valid.
    let s = unsafe {
        ffi::nk_add_partition(
            c_kc.as_ptr(),
            c_svc.as_ptr(),
            c_acct.as_ptr(),
            c_pids.as_ptr(),
            pw_ptr,
            pw_len,
        )
    };
    check_status(s)
}

pub fn login_password(service: &str, account: &str) -> Result<Vec<u8>, MacOsError> {
    let c_svc = to_cstring(service)?;
    let c_acct = to_cstring(account)?;
    let mut data: *mut c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    // SAFETY: C strings and out-pointers are valid.
    let s = unsafe { ffi::nk_login_password(c_svc.as_ptr(), c_acct.as_ptr(), &mut data, &mut len) };
    if s != ffi::ERR_SEC_SUCCESS {
        if !data.is_null() {
            // SAFETY: Returned by SecKeychainFindGenericPassword.
            unsafe { ffi::nk_free_keychain_content(data, len) };
        }
        return Err(MacOsError::from_status(s));
    }
    if data.is_null() || len == 0 {
        if !data.is_null() {
            // SAFETY: Returned by SecKeychainFindGenericPassword.
            unsafe { ffi::nk_free_keychain_content(data, len) };
        }
        return Ok(Vec::new());
    }
    // SAFETY: data points to len bytes from SecKeychainFindGenericPassword; zeroed & freed immediately.
    let out = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len as usize) }.to_vec();
    unsafe { ffi::nk_free_keychain_content(data, len) };
    Ok(out)
}

pub fn read_noninteractive(
    keychain_path: &str,
    service: &str,
    account: &str,
) -> Result<(), MacOsError> {
    let c_kc = to_cstring(keychain_path)?;
    let c_svc = to_cstring(service)?;
    let c_acct = to_cstring(account)?;
    // SAFETY: All C strings are valid.
    let s = unsafe { ffi::nk_read_noninteractive(c_kc.as_ptr(), c_svc.as_ptr(), c_acct.as_ptr()) };
    check_status(s)
}

// ---- handover ----

pub fn handover_available() -> bool {
    // SAFETY: Pure dlsym check.
    unsafe { ffi::nkh_available() != 0 }
}

pub fn canonical_requirement(text: &str) -> Result<String, MacOsError> {
    let c_text = to_cstring(text)?;
    let mut buf = vec![0u8; 4096];
    // SAFETY: c_text and buf are valid.
    let s = unsafe {
        ffi::nkh_canonical(
            c_text.as_ptr(),
            buf.as_mut_ptr().cast::<c_char>(),
            buf.len(),
        )
    };
    check_status(s)?;
    // SAFETY: nkh_canonical NUL-terminates buf on success.
    Ok(unsafe { CStr::from_ptr(buf.as_ptr().cast::<c_char>()) }
        .to_string_lossy()
        .into_owned())
}

pub fn self_requirement() -> Result<String, MacOsError> {
    let mut buf = vec![0u8; 4096];
    // SAFETY: buf is valid.
    let s = unsafe { ffi::nkh_self_requirement(buf.as_mut_ptr().cast::<c_char>(), buf.len()) };
    check_status(s)?;
    // SAFETY: nkh_self_requirement NUL-terminates buf on success.
    Ok(unsafe { CStr::from_ptr(buf.as_ptr().cast::<c_char>()) }
        .to_string_lossy()
        .into_owned())
}

pub fn self_meets(requirement: &str) -> Result<bool, MacOsError> {
    let c_req = to_cstring(requirement)?;
    let mut meets: c_int = 0;
    // SAFETY: c_req and meets are valid.
    let s = unsafe { ffi::nkh_self_meets(c_req.as_ptr(), &mut meets) };
    check_status(s)?;
    Ok(meets != 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustStatus {
    Leave = 0,
    Lacks = 1,
    Has = 2,
}

pub fn trust_status(
    keychain_path: &str,
    service: &str,
    account: &str,
    self_req: &str,
    want_req: &str,
) -> Result<TrustStatus, MacOsError> {
    let c_kc = to_cstring(keychain_path)?;
    let c_svc = to_cstring(service)?;
    let c_acct = to_cstring(account)?;
    let c_self = to_cstring(self_req)?;
    let c_want = to_cstring(want_req)?;
    let mut state: c_int = ffi::NKH_TRUST_LEAVE;
    // SAFETY: All C strings and state pointer are valid.
    let s = unsafe {
        ffi::nkh_trust_status(
            c_kc.as_ptr(),
            c_svc.as_ptr(),
            c_acct.as_ptr(),
            c_self.as_ptr(),
            c_want.as_ptr(),
            &mut state,
        )
    };
    check_status(s)?;
    match state {
        ffi::NKH_TRUST_LACKS => Ok(TrustStatus::Lacks),
        ffi::NKH_TRUST_HAS => Ok(TrustStatus::Has),
        _ => Ok(TrustStatus::Leave),
    }
}

pub fn handover_read(
    keychain_path: &str,
    service: &str,
    account: &str,
) -> Result<Vec<u8>, MacOsError> {
    let c_kc = to_cstring(keychain_path)?;
    let c_svc = to_cstring(service)?;
    let c_acct = to_cstring(account)?;
    let mut data: *mut c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    // SAFETY: C strings and out-pointers are valid.
    let s = unsafe {
        ffi::nkh_read(
            c_kc.as_ptr(),
            c_svc.as_ptr(),
            c_acct.as_ptr(),
            &mut data,
            &mut len,
        )
    };
    if s != ffi::ERR_SEC_SUCCESS {
        if !data.is_null() {
            // SAFETY: Allocated by SecKeychainFindGenericPassword.
            unsafe { ffi::nk_free_keychain_content(data, len) };
        }
        return Err(MacOsError::from_status(s));
    }
    if data.is_null() || len == 0 {
        if !data.is_null() {
            // SAFETY: Allocated by SecKeychainFindGenericPassword.
            unsafe { ffi::nk_free_keychain_content(data, len) };
        }
        return Ok(Vec::new());
    }
    // SAFETY: data points to len bytes; zeroed and freed immediately.
    let out = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len as usize) }.to_vec();
    unsafe { ffi::nk_free_keychain_content(data, len) };
    Ok(out)
}

pub fn handover_add(
    keychain_path: &str,
    service: &str,
    account: &str,
    label: &str,
    value: &[u8],
    requirement: Option<&str>,
) -> Result<(), MacOsError> {
    let c_kc = to_cstring(keychain_path)?;
    let c_svc = to_cstring(service)?;
    let c_acct = to_cstring(account)?;
    let c_label = to_cstring(label)?;
    let c_req = opt_cstring(requirement)?;
    let (val_ptr, val_len) = slice_ptr_len(value)?;
    // SAFETY: All C strings and value slice are valid.
    let s = unsafe {
        ffi::nkh_add(
            c_kc.as_ptr(),
            c_svc.as_ptr(),
            c_acct.as_ptr(),
            c_label.as_ptr(),
            val_ptr,
            val_len,
            opt_cptr(&c_req),
        )
    };
    check_status(s)
}

pub fn handover_delete(
    keychain_path: &str,
    service: &str,
    account: &str,
) -> Result<(), MacOsError> {
    let c_kc = to_cstring(keychain_path)?;
    let c_svc = to_cstring(service)?;
    let c_acct = to_cstring(account)?;
    // SAFETY: All C strings are valid.
    let s = unsafe { ffi::nkh_delete(c_kc.as_ptr(), c_svc.as_ptr(), c_acct.as_ptr()) };
    check_status(s)
}

pub fn handover_unlock(keychain_path: &str, password: &[u8]) -> Result<(), MacOsError> {
    let c_kc = to_cstring(keychain_path)?;
    let (pw_ptr, pw_len) = slice_ptr_len(password)?;
    // SAFETY: c_kc and pw_ptr/pw_len are valid.
    let s = unsafe { ffi::nkh_unlock(c_kc.as_ptr(), pw_ptr, pw_len) };
    check_status(s)
}

// ---- LocalAuthentication (presence) ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaPolicy {
    DeviceOwnerAuthentication = ffi::NK_LA_POLICY_DEVICE_OWNER_AUTH as isize,
    DeviceOwnerAuthenticationWithBiometrics =
        ffi::NK_LA_POLICY_DEVICE_OWNER_AUTH_BIOMETRICS as isize,
    BiometricsOrCompanion = ffi::NK_LA_POLICY_BIOMETRICS_OR_COMPANION as isize,
    Companion = ffi::NK_LA_POLICY_COMPANION as isize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaError {
    AuthenticationFailed,
    UserCancel,
    UserFallback,
    SystemCancel,
    PasscodeNotSet,
    BiometryNotAvailable,
    BiometryNotEnrolled,
    BiometryLockout,
    AppCancel,
    InvalidContext,
    CompanionNotAvailable,
    BiometryNotPaired,
    BiometryDisconnected,
    InvalidDimensions,
    NotInteractive,
    Timeout,
    Unknown(i32),
}

impl LaError {
    pub fn from_code(code: c_int) -> Result<(), Self> {
        match code {
            ffi::NK_LA_SUCCESS => Ok(()),
            ffi::NK_LA_ERROR_AUTHENTICATION_FAILED => Err(Self::AuthenticationFailed),
            ffi::NK_LA_ERROR_USER_CANCEL => Err(Self::UserCancel),
            ffi::NK_LA_ERROR_USER_FALLBACK => Err(Self::UserFallback),
            ffi::NK_LA_ERROR_SYSTEM_CANCEL => Err(Self::SystemCancel),
            ffi::NK_LA_ERROR_PASSCODE_NOT_SET => Err(Self::PasscodeNotSet),
            ffi::NK_LA_ERROR_BIOMETRY_NOT_AVAILABLE => Err(Self::BiometryNotAvailable),
            ffi::NK_LA_ERROR_BIOMETRY_NOT_ENROLLED => Err(Self::BiometryNotEnrolled),
            ffi::NK_LA_ERROR_BIOMETRY_LOCKOUT => Err(Self::BiometryLockout),
            ffi::NK_LA_ERROR_APP_CANCEL => Err(Self::AppCancel),
            ffi::NK_LA_ERROR_INVALID_CONTEXT => Err(Self::InvalidContext),
            ffi::NK_LA_ERROR_COMPANION_NOT_AVAILABLE => Err(Self::CompanionNotAvailable),
            ffi::NK_LA_ERROR_BIOMETRY_NOT_PAIRED => Err(Self::BiometryNotPaired),
            ffi::NK_LA_ERROR_BIOMETRY_DISCONNECTED => Err(Self::BiometryDisconnected),
            ffi::NK_LA_ERROR_INVALID_DIMENSIONS => Err(Self::InvalidDimensions),
            ffi::NK_LA_ERROR_NOT_INTERACTIVE => Err(Self::NotInteractive),
            ffi::NK_LA_ERROR_TIMEOUT => Err(Self::Timeout),
            other => Err(Self::Unknown(other)),
        }
    }

    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::NotInteractive | Self::PasscodeNotSet)
    }

    pub fn is_cancelled(&self) -> bool {
        matches!(
            self,
            Self::UserCancel | Self::SystemCancel | Self::AppCancel | Self::Timeout
        )
    }
}

impl fmt::Display for LaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthenticationFailed => write!(f, "authentication failed"),
            Self::UserCancel => write!(f, "user cancel"),
            Self::UserFallback => write!(f, "user fallback"),
            Self::SystemCancel => write!(f, "system cancel"),
            Self::PasscodeNotSet => write!(f, "passcode not set"),
            Self::BiometryNotAvailable => write!(f, "biometry not available"),
            Self::BiometryNotEnrolled => write!(f, "biometry not enrolled"),
            Self::BiometryLockout => write!(f, "biometry lockout"),
            Self::AppCancel => write!(f, "app cancel"),
            Self::InvalidContext => write!(f, "invalid context"),
            Self::CompanionNotAvailable => write!(f, "companion not available"),
            Self::BiometryNotPaired => write!(f, "biometry not paired"),
            Self::BiometryDisconnected => write!(f, "biometry disconnected"),
            Self::InvalidDimensions => write!(f, "invalid dimensions"),
            Self::NotInteractive => write!(f, "not interactive"),
            Self::Timeout => write!(f, "timed out"),
            Self::Unknown(code) => write!(f, "unknown authentication error: {code}"),
        }
    }
}

impl std::error::Error for LaError {}

struct LaContextInner {
    ptr: NonNull<ffi::nk_la_context_t>,
}

// SAFETY: LAContext methods used here (canEvaluatePolicy, evaluatePolicy, invalidate)
// are safe to invoke across threads; lifetime is managed via Arc until all handles drop.
unsafe impl Send for LaContextInner {}
// SAFETY: Same as Send; invalidate is explicitly documented/used from concurrent cancellation paths.
unsafe impl Sync for LaContextInner {}

impl Drop for LaContextInner {
    fn drop(&mut self) {
        // SAFETY: ptr was returned by nk_la_context_new and is uniquely owned when Arc count hits 0.
        unsafe { ffi::nk_la_context_free(self.ptr.as_ptr()) };
    }
}

#[derive(Clone)]
pub struct LaCancelHandle {
    inner: Arc<LaContextInner>,
}

impl LaCancelHandle {
    pub fn invalidate(&self) {
        // SAFETY: inner.ptr is valid for the lifetime of Arc<LaContextInner>.
        unsafe { ffi::nk_la_invalidate(self.inner.ptr.as_ptr()) };
    }
}

pub struct LaContext {
    inner: Arc<LaContextInner>,
}

const MAX_TIMEOUT_MS: u128 = (i64::MAX / 1_000_000) as u128;

fn timeout_to_ms(timeout: Option<Duration>) -> i64 {
    match timeout {
        Some(d) => d.as_millis().clamp(1, MAX_TIMEOUT_MS) as i64,
        None => 0,
    }
}

impl LaContext {
    pub fn new() -> Result<Self, LaError> {
        // SAFETY: Allocates a new LAContext wrapper.
        let ptr = unsafe { ffi::nk_la_context_new() };
        let ptr = NonNull::new(ptr).ok_or(LaError::InvalidContext)?;
        Ok(Self {
            inner: Arc::new(LaContextInner { ptr }),
        })
    }

    pub fn cancel_handle(&self) -> LaCancelHandle {
        LaCancelHandle {
            inner: Arc::clone(&self.inner),
        }
    }

    pub fn invalidate(&self) {
        // SAFETY: inner.ptr is valid for the lifetime of Arc<LaContextInner>.
        unsafe { ffi::nk_la_invalidate(self.inner.ptr.as_ptr()) };
    }

    pub fn can_evaluate(&self, policy: LaPolicy) -> Result<(), LaError> {
        // SAFETY: inner.ptr is valid.
        let code = unsafe { ffi::nk_la_can_evaluate(self.inner.ptr.as_ptr(), policy as c_int) };
        LaError::from_code(code)
    }

    pub fn evaluate(
        &self,
        policy: LaPolicy,
        reason: &str,
        timeout: Option<Duration>,
    ) -> Result<(), LaError> {
        let c_reason = CString::new(reason).unwrap_or_else(|_| {
            // Strip any NUL bytes rather than failing.
            CString::new(reason.replace('\0', "")).unwrap_or_default()
        });
        let timeout_ms = timeout_to_ms(timeout);
        // SAFETY: inner.ptr and c_reason are valid.
        let code = unsafe {
            ffi::nk_la_evaluate(
                self.inner.ptr.as_ptr(),
                policy as c_int,
                c_reason.as_ptr(),
                timeout_ms,
            )
        };
        LaError::from_code(code)
    }
}

pub fn la_can_evaluate(policy: LaPolicy) -> Result<(), LaError> {
    let ctx = LaContext::new()?;
    ctx.can_evaluate(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_to_ms_clamps_without_overflow() {
        assert_eq!(timeout_to_ms(None), 0);
        assert_eq!(timeout_to_ms(Some(Duration::ZERO)), 1);
        assert_eq!(timeout_to_ms(Some(Duration::from_millis(250))), 250);

        let max_ms = timeout_to_ms(Some(Duration::MAX));
        assert_eq!(max_ms, i64::MAX / 1_000_000);
        assert!(max_ms.checked_mul(1_000_000).is_some());
    }
}
