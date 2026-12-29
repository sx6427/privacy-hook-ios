#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <stdio.h>
#import <string.h>
#import <time.h>
#import <execinfo.h>
#import <stdlib.h>

static NSString *const kSpoofShortVersion = @"1.9.21";
static NSString *const kSpoofBuildVersion = @"323";
static char gLogPath[1024];
static BOOL gInstalled = NO;

static void IMLog(NSString *fmt, ...) {
    @autoreleasepool {
        va_list args;
        va_start(args, fmt);
        NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
        va_end(args);

        if (gLogPath[0] == 0) {
            NSArray<NSString *> *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
            NSString *p = (dirs.count > 0) ? [dirs[0] stringByAppendingPathComponent:@"mt_ext.log"] : @"/tmp/mt_ext.log";
            snprintf(gLogPath, sizeof(gLogPath), "%s", p.fileSystemRepresentation);
        }
        FILE *f = fopen(gLogPath, "a");
        if (f) {
            time_t t = time(NULL);
            struct tm tmv;
            localtime_r(&t, &tmv);
            char ts[32];
            strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tmv);
            fprintf(f, "[%s] %s\n", ts, msg.UTF8String);
            fclose(f);
        }
    }
}

static BOOL IMSwizzleInstance(Class cls, SEL sel, IMP replacement, IMP *originalOut) {
    if (cls == Nil) return NO;
    Method m = class_getInstanceMethod(cls, sel);
    if (m == NULL) return NO;
    IMP old = method_getImplementation(m);
    if (old == replacement) return YES;
    if (originalOut) *originalOut = old;
    method_setImplementation(m, replacement);
    return YES;
}

#pragma mark - NSMutableURLRequest header spoof

static void (*orig_setValueForHeader)(id, SEL, NSString *, NSString *);
static void (*orig_setAllHeaders)(id, SEL, NSDictionary *);

static void my_setValueForHeader(id self, SEL _cmd, NSString *value, NSString *field) {
    if (field && [field caseInsensitiveCompare:@"MT-APP-Version"] == NSOrderedSame) {
        if (![value isEqualToString:kSpoofShortVersion]) {
            IMLog(@"header %@ %@ -> %@", field, value, kSpoofShortVersion);
        }
        value = kSpoofShortVersion;
    }
    orig_setValueForHeader(self, _cmd, value, field);
}

static void my_setAllHeaders(id self, SEL _cmd, NSDictionary *headers) {
    if ([headers isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *m = [headers mutableCopy];
        for (NSString *k in headers) {
            if ([k isKindOfClass:[NSString class]] && [k caseInsensitiveCompare:@"MT-APP-Version"] == NSOrderedSame) {
                IMLog(@"allHeaders %@ %@ -> %@", k, headers[k], kSpoofShortVersion);
                m[k] = kSpoofShortVersion;
            }
        }
        orig_setAllHeaders(self, _cmd, m);
        return;
    }
    orig_setAllHeaders(self, _cmd, headers);
}

#pragma mark - NSURLSession request injection (covers requests not using our setter hooks)

static void IMApplyHeader(NSMutableURLRequest *m) {
    if (m == nil) return;
    NSString *before = [m valueForHTTPHeaderField:@"MT-APP-Version"];
    if (![before isEqualToString:kSpoofShortVersion]) {
        IMLog(@"URLSession %@ %@ : MT-APP-Version %@ -> %@", m.HTTPMethod, m.URL.host, before, kSpoofShortVersion);
    }
    [m setValue:kSpoofShortVersion forHTTPHeaderField:@"MT-APP-Version"];
}

typedef NSURLSessionDataTask *(*DataTaskCompletionIMP)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *));
static DataTaskCompletionIMP orig_dataTaskCompletion;
static NSURLSessionDataTask *my_dataTaskCompletion(id self, SEL _cmd, NSURLRequest *request, void (^completion)(NSData *, NSURLResponse *, NSError *)) {
    NSMutableURLRequest *m = [request mutableCopy];
    IMApplyHeader(m);
    return orig_dataTaskCompletion(self, _cmd, m, completion);
}

typedef NSURLSessionDataTask *(*DataTaskIMP)(id, SEL, NSURLRequest *);
static DataTaskIMP orig_dataTask;
static NSURLSessionDataTask *my_dataTask(id self, SEL _cmd, NSURLRequest *request) {
    NSMutableURLRequest *m = [request mutableCopy];
    IMApplyHeader(m);
    return orig_dataTask(self, _cmd, m);
}

typedef NSURLSessionUploadTask *(*UploadDataCompletionIMP)(id, SEL, NSURLRequest *, NSData *, void (^)(NSData *, NSURLResponse *, NSError *));
static UploadDataCompletionIMP orig_uploadDataCompletion;
static NSURLSessionUploadTask *my_uploadDataCompletion(id self, SEL _cmd, NSURLRequest *request, NSData *data, void (^completion)(NSData *, NSURLResponse *, NSError *)) {
    NSMutableURLRequest *m = [request mutableCopy];
    IMApplyHeader(m);
    return orig_uploadDataCompletion(self, _cmd, m, data, completion);
}

typedef NSURLSessionUploadTask *(*UploadDataIMP)(id, SEL, NSURLRequest *, NSData *);
static UploadDataIMP orig_uploadData;
static NSURLSessionUploadTask *my_uploadData(id self, SEL _cmd, NSURLRequest *request, NSData *data) {
    NSMutableURLRequest *m = [request mutableCopy];
    IMApplyHeader(m);
    return orig_uploadData(self, _cmd, m, data);
}

#pragma mark - Local update prompt suppression

static void my_yxVersionCheck(id self, SEL _cmd, id arg) {
    IMLog(@"YXVersionCheck -check: suppressed");
}

static void my_forceUpdateShow(id self, SEL _cmd) {
    IMLog(@"MTForceUpdateAlertView -show suppressed");
}

static BOOL IMSwizzleClass(Class cls, SEL sel, IMP replacement, IMP *originalOut) {
    if (cls == Nil) return NO;
    Method m = class_getClassMethod(cls, sel);
    if (m == NULL) return NO;
    IMP old = method_getImplementation(m);
    if (old == replacement) return YES;
    if (originalOut) *originalOut = old;
    method_setImplementation(m, replacement);
    return YES;
}

#pragma mark - Bangcle Everisk / risk-control neutralization

static void my_void_noop(id self, SEL _cmd) {
    IMLog(@"suppressed %@ %@", NSStringFromClass(object_getClass(self)), NSStringFromSelector(_cmd));
}
static void my_void_silent(id self, SEL _cmd) {
    // Intentionally no logging: this worker runs very early, and Foundation
    // calls from inside it can deadlock before the main run loop starts.
}
static void my_void_obj(id self, SEL _cmd, id a) {
    IMLog(@"suppressed %@ %@", NSStringFromClass(object_getClass(self)), NSStringFromSelector(_cmd));
}
static void my_void_obj2(id self, SEL _cmd, id a, id b) {
    IMLog(@"suppressed %@ %@", NSStringFromClass(object_getClass(self)), NSStringFromSelector(_cmd));
}
static long long my_ll_obj(id self, SEL _cmd, id a) {
    IMLog(@"suppressed %@ %@ -> 0", NSStringFromClass(object_getClass(self)), NSStringFromSelector(_cmd));
    return 0;
}
static long long my_ll_obj2(id self, SEL _cmd, id a, id b) {
    IMLog(@"suppressed %@ %@ -> 0", NSStringFromClass(object_getClass(self)), NSStringFromSelector(_cmd));
    return 0;
}
static BOOL my_bool_no(id self, SEL _cmd) {
    IMLog(@"suppressed %@ %@ -> NO", NSStringFromClass(object_getClass(self)), NSStringFromSelector(_cmd));
    return NO;
}
static BOOL my_bool_no_obj(id self, SEL _cmd, id a) {
    IMLog(@"suppressed %@ %@ -> NO", NSStringFromClass(object_getClass(self)), NSStringFromSelector(_cmd));
    return NO;
}
static BOOL my_bool_no_obj2(id self, SEL _cmd, id a, id b) {
    IMLog(@"suppressed %@ %@ -> NO", NSStringFromClass(object_getClass(self)), NSStringFromSelector(_cmd));
    return NO;
}
static void my_void_bool(id self, SEL _cmd, BOOL v) {
    IMLog(@"suppressed %@ %@", NSStringFromClass(object_getClass(self)), NSStringFromSelector(_cmd));
}
static void my_void_ull(id self, SEL _cmd, unsigned long long v) {
    IMLog(@"suppressed %@ %@", NSStringFromClass(object_getClass(self)), NSStringFromSelector(_cmd));
}
static unsigned long long my_ull_no(id self, SEL _cmd) {
    static unsigned long long n = 0;
    n++;
    unsigned long long v;
    if (n == 1) v = ~0ULL;
    else if (n == 2) v = 0;
    else if (n == 3) v = 0xFFFFFFFFULL;
    else if (n <= 67) v = 1ULL << (n - 4);
    else v = ~0ULL;
    if (n <= 8 || (n % 500) == 0) {
        IMLog(@"call#%llu %@ %@ -> 0x%llx", n, NSStringFromClass(object_getClass(self)), NSStringFromSelector(_cmd), v);
        if (n <= 3) {
            void *bt[12];
            int bn = backtrace(bt, 12);
            for (int i = 0; i < bn; i++) IMLog(@"  bt[%d]=%p", i, bt[i]);
        }
    }
    return v;
}
static id my_nil_noarg(id self, SEL _cmd) {
    IMLog(@"suppressed %@ %@ -> nil", NSStringFromClass(object_getClass(self)), NSStringFromSelector(_cmd));
    return nil;
}
static id my_nil_obj(id self, SEL _cmd, id a) {
    IMLog(@"suppressed %@ %@ -> nil", NSStringFromClass(object_getClass(self)), NSStringFromSelector(_cmd));
    return nil;
}
static id my_nil_obj2(id self, SEL _cmd, id a, id b) {
    return nil;
}
static id my_heimdall_sharedInstance(id self, SEL _cmd) {
    // Return a real (zero-initialized) NEHeimdall object without running the
    // obfuscated original +sharedInstance, which contains anti-debug traps.
    static id inst = nil;
    if (inst == nil) {
        Class c = objc_getClass("NEHeimdall");
        if (c != Nil) inst = class_createInstance(c, 0);
    }
    return inst;
}
static id my_safeguard_sharedInstance(id self, SEL _cmd) {
    static id inst = nil;
    if (inst == nil) {
        Class c = objc_getClass("NESafeguard");
        if (c != Nil) inst = class_createInstance(c, 0);
    }
    return inst;
}

#pragma mark - Startup stage tracing

static void (*orig_spaSetup)(id, SEL);
static void my_trace_spaSetup(id self, SEL _cmd) {
    IMLog(@"enter YXLifecycleSpa -spaSetup");
    orig_spaSetup(self, _cmd);
    IMLog(@"exit YXLifecycleSpa -spaSetup");
}
static void (*orig_loadCNDData)(id, SEL);
static void my_trace_loadCNDData(id self, SEL _cmd) {
    IMLog(@"enter MTSpaManager -loadCNDData");
    orig_loadCNDData(self, _cmd);
    IMLog(@"exit MTSpaManager -loadCNDData");
}
static id (*orig_startRequest)(id, SEL, id, id);
static id my_trace_startRequest(id self, SEL _cmd, id a, id b) {
    IMLog(@"enter MTBaseRequest -startWithSuccess:failure:");
    id r = orig_startRequest(self, _cmd, a, b);
    IMLog(@"exit MTBaseRequest -startWithSuccess:failure: -> %@", r);
    return r;
}
static void (*orig_initBMK)(id, SEL, id);
static void my_trace_initBMK(id self, SEL _cmd, id a) {
    IMLog(@"enter YXLifecycleLBS -initBMKConfig:");
    orig_initBMK(self, _cmd, a);
    IMLog(@"exit YXLifecycleLBS -initBMKConfig:");
}
static void (*orig_setupUUID)(id, SEL);
static void my_trace_setupUUID(id self, SEL _cmd) {
    IMLog(@"enter YXLifecycleMouTai -setupUUID");
    orig_setupUUID(self, _cmd);
    IMLog(@"exit YXLifecycleMouTai -setupUUID");
}
static void my_atexit_handler(void) {
    IMLog(@"atexit called");
    void *bt[16];
    int n = backtrace(bt, 16);
    for (int i = 0; i < n; i++) IMLog(@"  exit-bt[%d]=%p", i, bt[i]);
}

typedef struct {
    Class cls;
    IMP orig;
} YXTraceEntry;
static YXTraceEntry gYXEntries[160];
static int gYXEntryCount = 0;

static BOOL my_trace_lifecycle_didFinish(id self, SEL _cmd, id app, id options) {
    Class sc = object_getClass(self);
    IMP orig = NULL;
    Class best = Nil;
    for (int i = 0; i < gYXEntryCount; i++) {
        if (gYXEntries[i].cls == sc) {
            orig = gYXEntries[i].orig;
            best = sc;
            break;
        }
    }
    if (orig == NULL) {
        for (int i = 0; i < gYXEntryCount; i++) {
            Class c = gYXEntries[i].cls;
            if ([self isKindOfClass:c] && (best == Nil || [c isSubclassOfClass:best])) {
                best = c;
                orig = gYXEntries[i].orig;
            }
        }
    }
    if (orig == NULL) return NO;
    NSString *cn = NSStringFromClass(sc);
    IMLog(@"enter %@ -application:didFinishLaunchingWithOptions:", cn);
    BOOL ret = ((BOOL (*)(id, SEL, id, id))orig)(self, _cmd, app, options);
    IMLog(@"exit %@ -application:didFinishLaunchingWithOptions: -> %d", cn, ret);
    return ret;
}

static void IMInstallLifecycleTracing(void) {
    SEL sel = @selector(application:didFinishLaunchingWithOptions:);
    int count = objc_getClassList(NULL, 0);
    if (count <= 0) return;
    Class *buf = (Class *)malloc(sizeof(Class) * count);
    if (!buf) return;
    count = objc_getClassList(buf, count);
    for (int i = 0; i < count && gYXEntryCount < 150; i++) {
        Class c = buf[i];
        const char *nm = class_getName(c);
        if (nm == NULL || strncmp(nm, "YXLifecycle", 11) != 0) continue;
        Method m = class_getInstanceMethod(c, sel);
        if (m == NULL) continue;
        Class sup = class_getSuperclass(c);
        Method sm = (sup != Nil) ? class_getInstanceMethod(sup, sel) : NULL;
        if (m == sm) continue;
        IMP old = method_getImplementation(m);
        if (old == (IMP)my_trace_lifecycle_didFinish) continue;
        gYXEntries[gYXEntryCount].cls = c;
        gYXEntries[gYXEntryCount].orig = old;
        gYXEntryCount++;
        method_setImplementation(m, (IMP)my_trace_lifecycle_didFinish);
    }
    free(buf);
    IMLog(@"wrapped %d YXLifecycle didFinish methods", gYXEntryCount);
}

static void IMDisableRiskControl(void) {
    // Skip Umeng analytics (its config/reachability init crashes on this re-signed iOS 14.6 app).
    Class umLife = objc_getClass("YXLifecycleUmeng");
    if (umLife != Nil) {
        if (IMSwizzleClass(umLife, @selector(umengSetup:), (IMP)my_void_obj, NULL)) {
            IMLog(@"hooked YXLifecycleUmeng +umengSetup:");
        }
    }
    Class umConf = objc_getClass("UMConfigure");
    if (umConf != Nil) {
        if (IMSwizzleClass(umConf, @selector(initWithAppkey:channel:), (IMP)my_void_obj2, NULL)) {
            IMLog(@"hooked UMConfigure +initWithAppkey:channel:");
        }
    }

    // Skip Bugly crash reporting; its SDK also crashes during startup on this re-signed app.
    Class buglyLife = objc_getClass("YXLifecycleBugly");
    if (buglyLife != Nil) {
        if (IMSwizzleInstance(buglyLife, @selector(buglySetup), (IMP)my_void_noop, NULL)) {
            IMLog(@"hooked YXLifecycleBugly -buglySetup");
        }
    }
    Class buglyCls = objc_getClass("Bugly");
    if (buglyCls != Nil) {
        IMSwizzleClass(buglyCls, @selector(startWithAppId:config:), (IMP)my_void_obj2, NULL);
        IMLog(@"hooked Bugly +startWithAppId:config:");
    }

    // Disable Baidu Safe SDK (HSSS/HSDKLib): on this re-signed iOS 14.6 app
    // HSSSBusinessHelpTools +sharedInstance traps during SPA setup. The
    // original app logged "Baidu Safe SDK initialize failed" and still ran,
    // so fail it gracefully by returning nil.
    Class baiduMgr = objc_getClass("MTBaiduSafeManager");
    if (baiduMgr != Nil) {
        IMSwizzleInstance(baiduMgr, @selector(initializeBaiduSafeSDK), (IMP)my_void_noop, NULL);
        IMSwizzleInstance(baiduMgr, @selector(updateBaiduToken), (IMP)my_nil_noarg, NULL);
        IMLog(@"hooked MTBaiduSafeManager");
    }
    Class hsdk = objc_getClass("HSDKLib");
    if (hsdk != Nil) {
        IMSwizzleInstance(hsdk, @selector(getZInfoWithEvent:), (IMP)my_nil_obj, NULL);
        IMSwizzleInstance(hsdk, @selector(getZInfoWithBridgeEvent:), (IMP)my_nil_obj, NULL);
        IMLog(@"hooked HSDKLib getZInfo");
    }

    // NetEase Heimdall's obfuscated +sharedInstance contains anti-debug traps.
    // Returning nil makes its caller spin forever, and skipping balanceBeam
    // stalls startup; instead return a valid zero-initialized singleton.
    Class heimdall = objc_getClass("NEHeimdall");
    if (heimdall != Nil) {
        if (IMSwizzleClass(heimdall, @selector(sharedInstance), (IMP)my_heimdall_sharedInstance, NULL)) {
            IMLog(@"hooked NEHeimdall +sharedInstance -> dummy instance");
        }
        // Its getters/setters are obfuscated with the same anti-debug traps;
        // replace them with trivial safe implementations on the dummy.
        IMSwizzleInstance(heimdall, @selector(isAllProtect), (IMP)my_bool_no, NULL);
        IMSwizzleInstance(heimdall, @selector(setAllProtect:), (IMP)my_void_bool, NULL);
        IMSwizzleInstance(heimdall, @selector(disableOptions), (IMP)my_ull_no, NULL);
        IMSwizzleInstance(heimdall, @selector(setDisableOptions:), (IMP)my_void_ull, NULL);
        IMSwizzleInstance(heimdall, @selector(delegate), (IMP)my_nil_noarg, NULL);
        IMSwizzleInstance(heimdall, @selector(setDelegate:), (IMP)my_void_obj, NULL);
    }

    // NESafeguard is the companion method-hook guard; make its checks safe.
    Class safeguard = objc_getClass("NESafeguard");
    if (safeguard != Nil) {
        IMSwizzleClass(safeguard, @selector(sharedInstance), (IMP)my_safeguard_sharedInstance, NULL);
        IMSwizzleInstance(safeguard, @selector(isAllProtect), (IMP)my_bool_no, NULL);
        IMSwizzleInstance(safeguard, @selector(setAllProtect:), (IMP)my_void_bool, NULL);
        IMSwizzleInstance(safeguard, @selector(needGuard:), (IMP)my_bool_no_obj, NULL);
        IMSwizzleInstance(safeguard, @selector(methodHasOverwrited:cls:), (IMP)my_bool_no_obj2, NULL);
        IMSwizzleInstance(safeguard, @selector(addToWhiteList:), (IMP)my_void_obj, NULL);
        IMLog(@"hooked NESafeguard sharedInstance + guard checks");
    }

    // Skip the app's risk-control setup entirely (RiskStub is Bangcle Everisk).
    Class rm = objc_getClass("YXLifecycleRiskManage");
    if (rm != Nil) {
        if (IMSwizzleInstance(rm, @selector(riskManageSetup), (IMP)my_void_noop, NULL)) {
            IMLog(@"hooked YXLifecycleRiskManage -riskManageSetup");
        }
    }

    Class rs = objc_getClass("RiskStub");
    if (rs != Nil) {
        IMSwizzleClass(rs, @selector(initBangcleEverisk:), (IMP)my_void_obj, NULL);
        IMSwizzleClass(rs, @selector(initBangcleEveriskWithKey:), (IMP)my_ll_obj, NULL);
        IMSwizzleClass(rs, @selector(initBangcleEveriskWithKey:withDataCallback:), (IMP)my_ll_obj2, NULL);
        IMSwizzleClass(rs, @selector(registerServiceWithDataBlock:), (IMP)my_void_obj, NULL);
        IMSwizzleClass(rs, @selector(setGroupIdentifiersWithAppGroup:keychainGroup:), (IMP)my_void_obj2, NULL);
        IMSwizzleClass(rs, @selector(registerAlertActionHandler:), (IMP)my_void_obj, NULL);
        IMSwizzleClass(rs, @selector(addUrl:withBusinessUrl:), (IMP)my_void_obj2, NULL);
        IMSwizzleClass(rs, @selector(setLoginInfo:), (IMP)my_void_obj, NULL);
        IMSwizzleClass(rs, @selector(appEnterBackground), (IMP)my_void_noop, NULL);
        IMSwizzleClass(rs, @selector(appEnterForeground), (IMP)my_void_noop, NULL);
        IMSwizzleClass(rs, @selector(setScreenSharingCheckerEnabled:), (IMP)my_void_obj, NULL);
        IMSwizzleClass(rs, @selector(setStandardForNormalDevice:), (IMP)my_void_obj, NULL);
        IMSwizzleClass(rs, @selector(setAudioExclusiveMode), (IMP)my_void_noop, NULL);
        IMSwizzleClass(rs, @selector(checkOnDemandAgain), (IMP)my_void_noop, NULL);
        IMLog(@"hooked RiskStub class methods");
    }

    Class jb = objc_getClass("NTESVCJailbreakCheck");
    if (jb != Nil) {
        IMSwizzleClass(jb, @selector(isJailbroken), (IMP)my_bool_no, NULL);
        IMSwizzleClass(jb, @selector(isTheDeviceJailbroken), (IMP)my_bool_no, NULL);
        IMSwizzleClass(jb, @selector(isTheApplicationCracked), (IMP)my_bool_no, NULL);
        IMSwizzleClass(jb, @selector(isTheApplicationTamperedWith), (IMP)my_bool_no, NULL);
        IMLog(@"hooked NTESVCJailbreakCheck");
    }

    // Startup tracing wrappers: log entry/exit of the next lifecycle and SPA
    // steps so a silent exit/hang can be localized to an exact method.
    Class lifeSpa = objc_getClass("YXLifecycleSpa");
    if (lifeSpa != Nil) {
        if (IMSwizzleInstance(lifeSpa, @selector(spaSetup), (IMP)my_trace_spaSetup, (IMP *)&orig_spaSetup)) {
            IMLog(@"wrapped YXLifecycleSpa -spaSetup");
        }
    }
    Class spaMgr = objc_getClass("MTSpaManager");
    if (spaMgr != Nil) {
        if (IMSwizzleInstance(spaMgr, @selector(loadCNDData), (IMP)my_trace_loadCNDData, (IMP *)&orig_loadCNDData)) {
            IMLog(@"wrapped MTSpaManager -loadCNDData");
        }
    }
    Class baseReq = objc_getClass("MTBaseRequest");
    if (baseReq != Nil) {
        if (IMSwizzleInstance(baseReq, @selector(startWithSuccess:failure:), (IMP)my_trace_startRequest, (IMP *)&orig_startRequest)) {
            IMLog(@"wrapped MTBaseRequest -startWithSuccess:failure:");
        }
    }
    Class lifeLBS = objc_getClass("YXLifecycleLBS");
    if (lifeLBS != Nil) {
        if (IMSwizzleInstance(lifeLBS, @selector(initBMKConfig:), (IMP)my_trace_initBMK, (IMP *)&orig_initBMK)) {
            IMLog(@"wrapped YXLifecycleLBS -initBMKConfig:");
        }
    }
    Class lifeMouTai = objc_getClass("YXLifecycleMouTai");
    if (lifeMouTai != Nil) {
        if (IMSwizzleInstance(lifeMouTai, @selector(setupUUID), (IMP)my_trace_setupUUID, (IMP *)&orig_setupUUID)) {
            IMLog(@"wrapped YXLifecycleMouTai -setupUUID");
        }
    }
}

static void IMInstallHooks(void) {
    if (gInstalled) return;
    gInstalled = YES;

    // 1) Request headers on mutable requests
    BOOL hookedSetValue = NO;
    BOOL hookedSetAll = NO;
    NSArray<NSString *> *reqClasses = @[@"NSMutableURLRequest", @"__NSCFURLRequest", @"NSURLRequest"];
    for (NSString *cn in reqClasses) {
        Class c = objc_getClass(cn.UTF8String);
        if (c == Nil) continue;
        if (!hookedSetValue && IMSwizzleInstance(c, @selector(setValue:forHTTPHeaderField:), (IMP)my_setValueForHeader, (IMP *)&orig_setValueForHeader)) {
            hookedSetValue = YES;
            IMLog(@"hooked %@ setValue:forHTTPHeaderField:", cn);
        }
        if (!hookedSetAll && IMSwizzleInstance(c, @selector(setAllHTTPHeaderFields:), (IMP)my_setAllHeaders, (IMP *)&orig_setAllHeaders)) {
            hookedSetAll = YES;
            IMLog(@"hooked %@ setAllHTTPHeaderFields:", cn);
        }
    }

    // 2) NSURLSession entry points: inject header into every request copy
    Class sessionCls = [NSURLSession class];
    if (IMSwizzleInstance(sessionCls, @selector(dataTaskWithRequest:completionHandler:), (IMP)my_dataTaskCompletion, (IMP *)&orig_dataTaskCompletion)) {
        IMLog(@"hooked NSURLSession dataTaskWithRequest:completionHandler:");
    }
    if (IMSwizzleInstance(sessionCls, @selector(dataTaskWithRequest:), (IMP)my_dataTask, (IMP *)&orig_dataTask)) {
        IMLog(@"hooked NSURLSession dataTaskWithRequest:");
    }
    if (IMSwizzleInstance(sessionCls, @selector(uploadTaskWithRequest:fromData:completionHandler:), (IMP)my_uploadDataCompletion, (IMP *)&orig_uploadDataCompletion)) {
        IMLog(@"hooked NSURLSession uploadTaskWithRequest:fromData:completionHandler:");
    }
    if (IMSwizzleInstance(sessionCls, @selector(uploadTaskWithRequest:fromData:), (IMP)my_uploadData, (IMP *)&orig_uploadData)) {
        IMLog(@"hooked NSURLSession uploadTaskWithRequest:fromData:");
    }

    // 3) App's own hard update checker / alert, if present at runtime
    Class yx = objc_getClass("YXVersionCheck");
    if (yx != Nil) {
        if (IMSwizzleInstance(yx, @selector(check:), (IMP)my_yxVersionCheck, NULL)) {
            IMLog(@"hooked YXVersionCheck -check:");
        }
    }
    Class alert = objc_getClass("MTForceUpdateAlertView");
    if (alert != Nil) {
        if (IMSwizzleInstance(alert, @selector(show), (IMP)my_forceUpdateShow, NULL)) {
            IMLog(@"hooked MTForceUpdateAlertView -show");
        }
    }

    IMDisableRiskControl();
    IMInstallLifecycleTracing();
    IMLog(@"initialized v17 (all lifecycle modules traced); spoof=%@/%@", kSpoofShortVersion, kSpoofBuildVersion);
}

__attribute__((constructor)) static void IMTweakInit(void) {
    @autoreleasepool {
        IMLog(@"dylib loaded (v18 late-hook mode)");
        atexit(my_atexit_handler);
        // Diagnostic: install nothing during dyld/ObjC initialization. Wait
        // until the app has had time to initialize its own anti-tamper stack.
        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
            @autoreleasepool {
                for (int i = 1; i <= 8; i++) {
                    [NSThread sleepForTimeInterval:1.0];
                    IMLog(@"heartbeat %d", i);
                }
                IMLog(@"late installing hooks");
                IMInstallHooks();
                IMLog(@"late hooks installed");
            }
        });
    }
}
