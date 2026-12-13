#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#include <Availability.h>
#include <stdatomic.h>
#include <stdlib.h>

#include "nokey_macos.h"

#if __MAC_OS_X_VERSION_MAX_ALLOWED < 150000
#define LAPolicyDeviceOwnerAuthenticationWithBiometricsOrCompanion LAPolicyDeviceOwnerAuthenticationWithBiometricsOrWatch
#define LAPolicyDeviceOwnerAuthenticationWithCompanion LAPolicyDeviceOwnerAuthenticationWithWatch
#define LAErrorCompanionNotAvailable LAErrorWatchNotAvailable
#endif

struct nk_la_context {
    void *la_ctx;
};

static LAPolicy nk_map_policy(int policy) {
    switch (policy) {
        case NK_LA_POLICY_DEVICE_OWNER_AUTH:
            return LAPolicyDeviceOwnerAuthentication;
        case NK_LA_POLICY_DEVICE_OWNER_AUTH_BIOMETRICS:
            return LAPolicyDeviceOwnerAuthenticationWithBiometrics;
        case NK_LA_POLICY_BIOMETRICS_OR_COMPANION:
            return LAPolicyDeviceOwnerAuthenticationWithBiometricsOrCompanion;
        case NK_LA_POLICY_COMPANION:
            return LAPolicyDeviceOwnerAuthenticationWithCompanion;
        default:
            return (LAPolicy)policy;
    }
}

nk_la_context_t *nk_la_context_new(void) {
    nk_la_context_t *wrap = (nk_la_context_t *)calloc(1, sizeof(nk_la_context_t));
    if (wrap == NULL) {
        return NULL;
    }
    @autoreleasepool {
        LAContext *ctx = [[LAContext alloc] init];
        if (ctx == nil) {
            free(wrap);
            return NULL;
        }
        wrap->la_ctx = (__bridge_retained void *)ctx;
    }
    return wrap;
}

void nk_la_context_free(nk_la_context_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    @autoreleasepool {
        if (ctx->la_ctx != NULL) {
            LAContext *la = (__bridge_transfer LAContext *)ctx->la_ctx;
            (void)la;
            ctx->la_ctx = NULL;
        }
    }
    free(ctx);
}

void nk_la_invalidate(nk_la_context_t *ctx) {
    if (ctx == NULL || ctx->la_ctx == NULL) {
        return;
    }
    @autoreleasepool {
        LAContext *la = (__bridge LAContext *)ctx->la_ctx;
        [la invalidate];
    }
}

int nk_la_can_evaluate(nk_la_context_t *ctx, int policy) {
    if (ctx == NULL || ctx->la_ctx == NULL) {
        return NK_LA_ERROR_INVALID_CONTEXT;
    }
    @autoreleasepool {
        LAContext *la = (__bridge LAContext *)ctx->la_ctx;
        NSError *error = nil;
        if ([la canEvaluatePolicy:nk_map_policy(policy) error:&error]) {
            return NK_LA_SUCCESS;
        }
        return error != nil ? (int)error.code : NK_LA_ERROR_AUTHENTICATION_FAILED;
    }
}

typedef struct nk_la_eval_box {
    atomic_int refs;
    atomic_int code;
} nk_la_eval_box_t;

static void nk_eval_box_release(nk_la_eval_box_t *box) {
    if (atomic_fetch_sub_explicit(&box->refs, 1, memory_order_acq_rel) == 1) {
        free(box);
    }
}

int nk_la_evaluate(nk_la_context_t *ctx, int policy, const char *reason, int64_t timeout_ms) {
    if (ctx == NULL || ctx->la_ctx == NULL) {
        return NK_LA_ERROR_INVALID_CONTEXT;
    }
    @autoreleasepool {
        LAContext *la = (__bridge LAContext *)ctx->la_ctx;
        LAPolicy laPolicy = nk_map_policy(policy);

        NSError *canErr = nil;
        if (![la canEvaluatePolicy:laPolicy error:&canErr]) {
            return canErr != nil ? (int)canErr.code : NK_LA_ERROR_AUTHENTICATION_FAILED;
        }

        NSString *nsReason = nil;
        if (reason != NULL) {
            nsReason = [NSString stringWithUTF8String:reason];
        }
        if (nsReason == nil) {
            nsReason = @"";
        }

        nk_la_eval_box_t *box = (nk_la_eval_box_t *)calloc(1, sizeof(nk_la_eval_box_t));
        if (box == NULL) {
            return NK_LA_ERROR_SYSTEM_CANCEL;
        }
        atomic_init(&box->refs, 2);
        atomic_init(&box->code, NK_LA_ERROR_AUTHENTICATION_FAILED);

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        [la evaluatePolicy:laPolicy
            localizedReason:nsReason
            reply:^(BOOL success, NSError *error) {
                int res = NK_LA_SUCCESS;
                if (!success) {
                    res = (error != nil) ? (int)error.code : NK_LA_ERROR_AUTHENTICATION_FAILED;
                }
                atomic_store_explicit(&box->code, res, memory_order_release);
                dispatch_semaphore_signal(sem);
                nk_eval_box_release(box);
            }];

        int finalCode;
        if (timeout_ms > 0) {
            const int64_t max_ms = INT64_MAX / (int64_t)NSEC_PER_MSEC;
            dispatch_time_t deadline = (timeout_ms > max_ms)
                ? DISPATCH_TIME_FOREVER
                : dispatch_time(DISPATCH_TIME_NOW, timeout_ms * (int64_t)NSEC_PER_MSEC);
            if (dispatch_semaphore_wait(sem, deadline) != 0) {
                [la invalidate];
                /* Wait briefly so an immediate cancel callback settles cleanly. */
                dispatch_time_t settle = dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC);
                dispatch_semaphore_wait(sem, settle);
                finalCode = NK_LA_ERROR_TIMEOUT;
            } else {
                finalCode = atomic_load_explicit(&box->code, memory_order_acquire);
            }
        } else {
            dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
            finalCode = atomic_load_explicit(&box->code, memory_order_acquire);
        }

        nk_eval_box_release(box);
        return finalCode;
    }
}
