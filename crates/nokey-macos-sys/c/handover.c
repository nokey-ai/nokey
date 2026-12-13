#include "nokey_macos.h"

#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

typedef OSStatus (*nkh_app_from_requirement_fn)(
    const char *description,
    SecRequirementRef requirement,
    SecTrustedApplicationRef *app
);
typedef OSStatus (*nkh_app_requirement_fn)(
    SecTrustedApplicationRef app,
    SecRequirementRef *requirement
);

static nkh_app_from_requirement_fn nkh_app_from_requirement(void) {
    return (nkh_app_from_requirement_fn)dlsym(RTLD_DEFAULT, "SecTrustedApplicationCreateFromRequirement");
}

static nkh_app_requirement_fn nkh_app_requirement(void) {
    return (nkh_app_requirement_fn)dlsym(RTLD_DEFAULT, "SecTrustedApplicationCopyRequirement");
}

int nkh_available(void) {
    return nkh_app_from_requirement() != NULL && nkh_app_requirement() != NULL;
}

static OSStatus nkh_compile(const char *text, SecRequirementRef *req) {
    if (text == NULL || req == NULL) {
        return errSecParam;
    }
    CFStringRef cf = CFStringCreateWithCString(NULL, text, kCFStringEncodingUTF8);
    if (cf == NULL) {
        return errSecAllocate;
    }
    OSStatus s = SecRequirementCreateWithString(cf, kSecCSDefaultFlags, req);
    CFRelease(cf);
    return s;
}

static OSStatus nkh_requirement_text(SecRequirementRef req, char *out, size_t out_len) {
    if (out == NULL || out_len == 0) {
        return errSecParam;
    }
    CFStringRef text = NULL;
    OSStatus s = SecRequirementCopyString(req, kSecCSDefaultFlags, &text);
    if (s != errSecSuccess) {
        return s;
    }
    if (!CFStringGetCString(text, out, (CFIndex)out_len, kCFStringEncodingUTF8)) {
        out[0] = '\0';
        s = errSecBufferTooSmall;
    }
    CFRelease(text);
    return s;
}

OSStatus nkh_canonical(const char *text, char *out, size_t out_len) {
    if (out == NULL || out_len == 0) {
        return errSecParam;
    }
    out[0] = '\0';
    SecRequirementRef req = NULL;
    OSStatus s = nkh_compile(text, &req);
    if (s != errSecSuccess) {
        return s;
    }
    s = nkh_requirement_text(req, out, out_len);
    CFRelease(req);
    return s;
}

OSStatus nkh_self_requirement(char *out, size_t out_len) {
    if (out == NULL || out_len == 0) {
        return errSecParam;
    }
    out[0] = '\0';
    SecCodeRef code = NULL;
    SecStaticCodeRef staticCode = NULL;
    SecRequirementRef req = NULL;
    OSStatus s = SecCodeCopySelf(kSecCSDefaultFlags, &code);
    if (s == errSecSuccess) {
        s = SecCodeCopyStaticCode(code, kSecCSDefaultFlags, &staticCode);
    }
    if (s == errSecSuccess) {
        s = SecCodeCopyDesignatedRequirement(staticCode, kSecCSDefaultFlags, &req);
    }
    if (s == errSecSuccess) {
        s = nkh_requirement_text(req, out, out_len);
    }
    if (req) {
        CFRelease(req);
    }
    if (staticCode) {
        CFRelease(staticCode);
    }
    if (code) {
        CFRelease(code);
    }
    return s;
}

OSStatus nkh_self_meets(const char *text, int *meets) {
    if (meets == NULL) {
        return errSecParam;
    }
    *meets = 0;
    SecRequirementRef req = NULL;
    SecCodeRef code = NULL;
    OSStatus s = nkh_compile(text, &req);
    if (s == errSecSuccess) {
        s = SecCodeCopySelf(kSecCSDefaultFlags, &code);
    }
    if (s == errSecSuccess) {
        *meets = (SecCodeCheckValidity(code, kSecCSDefaultFlags, req) == errSecSuccess) ? 1 : 0;
    }
    if (code) {
        CFRelease(code);
    }
    if (req) {
        CFRelease(req);
    }
    return s;
}

static OSStatus nkh_find(
    const char *kc_path,
    const char *svc,
    const char *acct,
    SecKeychainItemRef *item
) {
    if (kc_path == NULL || svc == NULL || acct == NULL || item == NULL) {
        return errSecParam;
    }
    *item = NULL;
    SecKeychainRef kc = NULL;
    OSStatus s = SecKeychainOpen(kc_path, &kc);
    if (s != errSecSuccess) {
        return s;
    }
    s = SecKeychainFindGenericPassword(
        kc,
        (UInt32)strlen(svc),
        svc,
        (UInt32)strlen(acct),
        acct,
        NULL,
        NULL,
        item
    );
    CFRelease(kc);
    return s;
}

OSStatus nkh_trust_status(
    const char *kc_path,
    const char *svc,
    const char *acct,
    const char *self_req,
    const char *want_req,
    int *state
) {
    if (self_req == NULL || want_req == NULL || state == NULL) {
        return errSecParam;
    }
    *state = NKH_TRUST_LEAVE;
    nkh_app_requirement_fn requirementOf = nkh_app_requirement();
    if (requirementOf == NULL) {
        return errSecUnimplemented;
    }
    SecKeychainItemRef item = NULL;
    OSStatus s = nkh_find(kc_path, svc, acct, &item);
    if (s != errSecSuccess) {
        return s;
    }
    SecAccessRef access = NULL;
    s = SecKeychainItemCopyAccess(item, &access);
    CFRelease(item);
    if (s != errSecSuccess) {
        return s;
    }

    int anyApp = 0;
    int selfTrusted = 0;
    int has = 0;
    CFArrayRef acls = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationDecrypt);
    for (CFIndex i = 0; acls != NULL && i < CFArrayGetCount(acls); i++) {
        CFArrayRef apps = NULL;
        CFStringRef desc = NULL;
        SecKeychainPromptSelector sel = 0;
        if (SecACLCopyContents((SecACLRef)CFArrayGetValueAtIndex(acls, i), &apps, &desc, &sel) != errSecSuccess) {
            continue;
        }
        if (apps == NULL) {
            anyApp = 1;
        }
        for (CFIndex j = 0; apps != NULL && j < CFArrayGetCount(apps); j++) {
            SecRequirementRef req = NULL;
            char text[4096];
            if (requirementOf((SecTrustedApplicationRef)CFArrayGetValueAtIndex(apps, j), &req) != errSecSuccess ||
                req == NULL) {
                continue;
            }
            if (nkh_requirement_text(req, text, sizeof(text)) == errSecSuccess) {
                if (strcmp(text, self_req) == 0) {
                    selfTrusted = 1;
                }
                if (strcmp(text, want_req) == 0) {
                    has = 1;
                }
            }
            CFRelease(req);
        }
        if (apps) {
            CFRelease(apps);
        }
        if (desc) {
            CFRelease(desc);
        }
    }
    if (acls) {
        CFRelease(acls);
    }
    CFRelease(access);
    if (has) {
        *state = NKH_TRUST_HAS;
    } else if (selfTrusted && !anyApp) {
        *state = NKH_TRUST_LACKS;
    }
    return errSecSuccess;
}

OSStatus nkh_read(
    const char *kc_path,
    const char *svc,
    const char *acct,
    void **data,
    UInt32 *len
) {
    if (kc_path == NULL || svc == NULL || acct == NULL || data == NULL || len == NULL) {
        return errSecParam;
    }
    *data = NULL;
    *len = 0;
    SecKeychainRef kc = NULL;
    OSStatus s = SecKeychainOpen(kc_path, &kc);
    if (s != errSecSuccess) {
        return s;
    }
    Boolean prev = true;
    SecKeychainGetUserInteractionAllowed(&prev);
    SecKeychainSetUserInteractionAllowed(false);
    s = SecKeychainFindGenericPassword(
        kc,
        (UInt32)strlen(svc),
        svc,
        (UInt32)strlen(acct),
        acct,
        len,
        data,
        NULL
    );
    SecKeychainSetUserInteractionAllowed(prev);
    CFRelease(kc);
    return s;
}

OSStatus nkh_add(
    const char *kc_path,
    const char *svc,
    const char *acct,
    const char *label,
    const void *value,
    UInt32 value_len,
    const char *requirement
) {
    if (kc_path == NULL || svc == NULL || acct == NULL || label == NULL ||
        (value == NULL && value_len > 0)) {
        return errSecParam;
    }
    SecKeychainRef kc = NULL;
    SecTrustedApplicationRef selfApp = NULL;
    SecTrustedApplicationRef otherApp = NULL;
    SecRequirementRef req = NULL;
    SecAccessRef access = NULL;
    CFMutableArrayRef apps = NULL;
    CFStringRef cfSvc = NULL;
    CFStringRef cfAcct = NULL;
    CFStringRef cfLabel = NULL;
    CFDataRef data = NULL;
    CFDictionaryRef attrs = NULL;

    OSStatus s = SecTrustedApplicationCreateFromPath(NULL, &selfApp);
    if (s == errSecSuccess && requirement != NULL && requirement[0] != '\0') {
        nkh_app_from_requirement_fn fromRequirement = nkh_app_from_requirement();
        s = (fromRequirement == NULL) ? errSecUnimplemented : nkh_compile(requirement, &req);
        if (s == errSecSuccess) {
            s = fromRequirement("nokey", req, &otherApp);
        }
    }
    if (s == errSecSuccess) {
        apps = CFArrayCreateMutable(NULL, 2, &kCFTypeArrayCallBacks);
        if (apps == NULL) {
            s = errSecAllocate;
        } else {
            CFArrayAppendValue(apps, selfApp);
            if (otherApp != NULL) {
                CFArrayAppendValue(apps, otherApp);
            }
            cfLabel = CFStringCreateWithCString(NULL, label, kCFStringEncodingUTF8);
            if (cfLabel == NULL) {
                s = errSecAllocate;
            } else {
                s = SecAccessCreate(cfLabel, apps, &access);
            }
        }
    }
    if (s == errSecSuccess) {
        s = SecKeychainOpen(kc_path, &kc);
    }
    if (s == errSecSuccess) {
        cfSvc = CFStringCreateWithCString(NULL, svc, kCFStringEncodingUTF8);
        cfAcct = CFStringCreateWithCString(NULL, acct, kCFStringEncodingUTF8);
        data = CFDataCreate(NULL, (const UInt8 *)value, (CFIndex)value_len);
        if (cfSvc == NULL || cfAcct == NULL || data == NULL) {
            s = errSecAllocate;
        } else {
            const void *keys[] = {
                kSecClass,
                kSecAttrService,
                kSecAttrAccount,
                kSecAttrLabel,
                kSecValueData,
                kSecUseKeychain,
                kSecAttrAccess
            };
            const void *vals[] = {
                kSecClassGenericPassword,
                cfSvc,
                cfAcct,
                cfLabel,
                data,
                kc,
                access
            };
            attrs = CFDictionaryCreate(
                NULL,
                keys,
                vals,
                7,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks
            );
            if (attrs == NULL) {
                s = errSecAllocate;
            } else {
                s = SecItemAdd(attrs, NULL);
            }
        }
    }

    if (attrs) {
        CFRelease(attrs);
    }
    if (data) {
        CFRelease(data);
    }
    if (cfAcct) {
        CFRelease(cfAcct);
    }
    if (cfSvc) {
        CFRelease(cfSvc);
    }
    if (kc) {
        CFRelease(kc);
    }
    if (access) {
        CFRelease(access);
    }
    if (cfLabel) {
        CFRelease(cfLabel);
    }
    if (apps) {
        CFRelease(apps);
    }
    if (req) {
        CFRelease(req);
    }
    if (otherApp) {
        CFRelease(otherApp);
    }
    if (selfApp) {
        CFRelease(selfApp);
    }
    return s;
}

OSStatus nkh_delete(const char *kc_path, const char *svc, const char *acct) {
    SecKeychainItemRef item = NULL;
    OSStatus s = nkh_find(kc_path, svc, acct, &item);
    if (s != errSecSuccess) {
        return s;
    }
    s = SecKeychainItemDelete(item);
    CFRelease(item);
    return s;
}

OSStatus nkh_unlock(const char *kc_path, const void *pw, UInt32 pw_len) {
    if (kc_path == NULL || (pw == NULL && pw_len > 0)) {
        return errSecParam;
    }
    SecKeychainRef kc = NULL;
    OSStatus s = SecKeychainOpen(kc_path, &kc);
    if (s != errSecSuccess) {
        return s;
    }
    s = SecKeychainUnlock(kc, pw_len, pw, true);
    CFRelease(kc);
    return s;
}
