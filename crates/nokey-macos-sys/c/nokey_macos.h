#ifndef NOKEY_MACOS_H
#define NOKEY_MACOS_H

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Zeroes len bytes of memory securely even if optimized aggressively. */
void nk_zero_mem(void *ptr, size_t len);

/* Frees a buffer allocated by nokey C shims after zeroing len bytes. */
void nk_free_bytes(void *ptr, size_t len);

/* Frees a SecKeychainItem content buffer after zeroing len bytes. */
void nk_free_keychain_content(void *data, UInt32 len);

/* Frees a C string allocated by nokey C shims. */
void nk_free_string(char *ptr);

/* Frees a string array returned by nk_item_list. */
void nk_free_string_list(char **list, size_t count);

/* Writes a human-readable Security.framework message for status into out.
 * Returns 1 if SecCopyErrorMessageString provided a message, 0 otherwise. */
int nk_osstatus_message(OSStatus status, char *out, size_t out_len);

/* ---- buildtrust.c ---- */

OSStatus nk_self_cdhash(char out[41], int *has_cert);
/* Reads an item only if `creator` is its first partition ID, which is the one
 * macOS set when the item was created. Sets *trusted to 0 and returns no data
 * otherwise. Never asks the user about an untrusted item. */
OSStatus nk_read_if_created_by(
    const char *kc_path,
    const char *svc,
    const char *acct,
    const char *creator,
    int *trusted,
    void **data,
    UInt32 *len
);

/* Path of the user's login keychain, from the account database, not $HOME. */
int nk_login_keychain_path(char *out, size_t out_len);

OSStatus nk_partition_status(const char *kc_path, const char *svc, const char *acct, const char *pid, int *missing);
OSStatus nk_partition_list(const char *kc_path, const char *svc, const char *acct, char *out, size_t out_len);
OSStatus nk_add_partition(const char *kc_path, const char *svc, const char *acct, const char *pids, const void *pw, UInt32 pw_len);
OSStatus nk_login_password(const char *svc, const char *acct, void **data, UInt32 *len);
OSStatus nk_read_noninteractive(const char *kc_path, const char *svc, const char *acct);

/* ---- handover.c ---- */

#define NKH_TRUST_LEAVE 0
#define NKH_TRUST_LACKS 1
#define NKH_TRUST_HAS   2

int nkh_available(void);
OSStatus nkh_canonical(const char *text, char *out, size_t out_len);
OSStatus nkh_self_requirement(char *out, size_t out_len);
OSStatus nkh_self_meets(const char *text, int *meets);
OSStatus nkh_trust_status(const char *kc_path, const char *svc, const char *acct, const char *self, const char *want, int *state);
OSStatus nkh_read(const char *kc_path, const char *svc, const char *acct, void **data, UInt32 *len);
OSStatus nkh_add(const char *kc_path, const char *svc, const char *acct, const char *label, const void *value, UInt32 value_len, const char *requirement);
OSStatus nkh_delete(const char *kc_path, const char *svc, const char *acct);
OSStatus nkh_unlock(const char *kc_path, const void *pw, UInt32 pw_len);

/* ---- keychain_ops.c ---- */

#define NK_SYNC_DEFAULT 0
#define NK_SYNC_ANY     1
#define NK_SYNC_YES     2
#define NK_SYNC_NO      3

#define NK_ACCESSIBLE_DEFAULT                         0
#define NK_ACCESSIBLE_WHEN_UNLOCKED                   1
#define NK_ACCESSIBLE_AFTER_FIRST_UNLOCK              2
#define NK_ACCESSIBLE_ALWAYS                          3
#define NK_ACCESSIBLE_WHEN_PASSCODE_SET_DEVICE_ONLY   4
#define NK_ACCESSIBLE_WHEN_UNLOCKED_DEVICE_ONLY       5
#define NK_ACCESSIBLE_AFTER_FIRST_UNLOCK_DEVICE_ONLY  6
#define NK_ACCESSIBLE_ALWAYS_DEVICE_ONLY              7

#define NK_TRUST_NONE  0
#define NK_TRUST_SELF  1
#define NK_TRUST_EMPTY 2

OSStatus nk_keychain_unlocked(const char *path, int *unlocked_out);
OSStatus nk_keychain_status(const char *path);
OSStatus nk_keychain_create(const char *path, const void *pw, UInt32 pw_len, int prompt_user);
OSStatus nk_keychain_unlock(const char *path, const void *pw, UInt32 pw_len);
OSStatus nk_keychain_lock(const char *path);
OSStatus nk_keychain_delete(const char *path);

OSStatus nk_item_get(
    const char *kc_path,
    const char *svc,
    const char *acct,
    int return_data,
    void **data_out,
    UInt32 *data_len_out,
    char **label_out,
    char **desc_out
);

OSStatus nk_item_set(
    const char *kc_path,
    const char *svc,
    const char *acct,
    const char *label,
    const char *desc,
    const void *data,
    UInt32 data_len,
    int synchronizable,
    int accessible,
    int trust_mode
);

OSStatus nk_item_delete(const char *kc_path, const char *svc, const char *acct);
OSStatus nk_item_list(const char *kc_path, const char *svc, char ***accounts_out, size_t *count_out);

/* ---- presence.m ---- */

#define NK_LA_SUCCESS 0
#define NK_LA_ERROR_TIMEOUT (-9999)

#define NK_LA_POLICY_DEVICE_OWNER_AUTH               2
#define NK_LA_POLICY_DEVICE_OWNER_AUTH_BIOMETRICS    1
#define NK_LA_POLICY_BIOMETRICS_OR_COMPANION         3
#define NK_LA_POLICY_COMPANION                       4

/* Canonical LAError codes (matching LocalAuthentication/LAError.h). */
#define NK_LA_ERROR_AUTHENTICATION_FAILED   (-1)
#define NK_LA_ERROR_USER_CANCEL             (-2)
#define NK_LA_ERROR_USER_FALLBACK           (-3)
#define NK_LA_ERROR_SYSTEM_CANCEL           (-4)
#define NK_LA_ERROR_PASSCODE_NOT_SET        (-5)
#define NK_LA_ERROR_BIOMETRY_NOT_AVAILABLE  (-6)
#define NK_LA_ERROR_BIOMETRY_NOT_ENROLLED   (-7)
#define NK_LA_ERROR_BIOMETRY_LOCKOUT        (-8)
#define NK_LA_ERROR_APP_CANCEL              (-9)
#define NK_LA_ERROR_INVALID_CONTEXT         (-10)
#define NK_LA_ERROR_COMPANION_NOT_AVAILABLE (-11)
#define NK_LA_ERROR_BIOMETRY_NOT_PAIRED     (-12)
#define NK_LA_ERROR_BIOMETRY_DISCONNECTED   (-13)
#define NK_LA_ERROR_INVALID_DIMENSIONS      (-14)
#define NK_LA_ERROR_NOT_INTERACTIVE         (-1004)

typedef struct nk_la_context nk_la_context_t;

nk_la_context_t *nk_la_context_new(void);
void nk_la_context_free(nk_la_context_t *ctx);
void nk_la_invalidate(nk_la_context_t *ctx);
int nk_la_can_evaluate(nk_la_context_t *ctx, int policy);
int nk_la_evaluate(nk_la_context_t *ctx, int policy, const char *reason, int64_t timeout_ms);

#ifdef __cplusplus
}
#endif

#endif /* NOKEY_MACOS_H */
