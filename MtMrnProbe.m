//
//  MtMrnProbe.m — 美团 MRNNetwork 只读抓包 dylib
//
//  目的：先只读抓一次 gamevideo-reward 的 getTask/reportEvent 真实请求与响应，
//        确认 iOS native 入口与签名结构，不做任何主动发请求（安全）。
//
//  Hook 目标（class-dump 已确认，见 _ios_objc_methods.py）：
//    MRNNetworkModule        request:resolver:rejecter:   v40@0:8@16@?24@?32
//    MRNNetworkTurboModule   request:resolve:reject:      v40@0:8@16@?24@?32
//    响应：handlerResult:error:resolver:rejecter:  /  handlerResult:error:uniqueId:resolve:reject:
//
//  落盘目录：App Documents/
//    mrn_req.jsonl   每次 request 的参数 dict（url/method/baseURL/data/headers/options）
//    mrn_res.jsonl   每次 handlerResult 的响应对象
//    mrn_probe.log   运行日志
//
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <unistd.h>
#include <time.h>
#include <stdio.h>

static NSLock *gLock = nil;
static NSMutableString *gLog = nil;
static int gReqCount = 0, gResCount = 0;

static NSString *docsDir(void) {
    return NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
}

static void L(NSString *fmt, ...) {
    if (!gLock) gLock = [NSLock new];
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    [gLock lock];
    if (!gLog) gLog = [NSMutableString new];
    [gLog appendFormat:@"%@\n", s];
    if (gLog.length > 60000) [gLog deleteCharactersInRange:NSMakeRange(0, 30000)];
    NSString *snap = [gLog copy];
    [gLock unlock];
    @try { [snap writeToFile:[docsDir() stringByAppendingPathComponent:@"mrn_probe.log"]
             atomically:YES encoding:NSUTF8StringEncoding error:nil]; } @catch (id e) {}
}

// 追加一行 JSON 到 jsonl（每次请求立即落盘，不缓冲）
static void appendLine(NSString *file, NSDictionary *obj) {
    @try {
        NSData *jd = [NSJSONSerialization dataWithJSONObject:obj
                       options:NSJSONWritingWithoutEscapingSlashes error:nil];
        if (!jd) return;
        NSString *line = [[NSString alloc] initWithData:jd encoding:NSUTF8StringEncoding];
        NSString *p = [docsDir() stringByAppendingPathComponent:file];
        NSFileManager *fm = [NSFileManager defaultManager];
        if (![fm fileExistsAtPath:p]) {
            [[line stringByAppendingString:@"\n"] writeToFile:p atomically:YES
                encoding:NSUTF8StringEncoding error:nil];
        } else {
            NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:p];
            [fh seekToEndOfFile];
            [fh writeData:[[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding]];
            [fh closeFile];
        }
    } @catch (id e) { L(@"appendLine ERR %@", e); }
}

// 把任意对象转成可 JSON 化的形式（block/NSString/NSData 特殊处理）
static id jsonable(id v) {
    if (!v) return @"";
    if ([v isKindOfClass:[NSString class]]) return v;
    if ([v isKindOfClass:[NSNumber class]]) return v;
    if ([v isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *o = [NSMutableDictionary new];
        for (id k in (NSDictionary *)v) [o setObject:jsonable([v objectForKey:k]) forKey:[k description]];
        return o;
    }
    if ([v isKindOfClass:[NSArray class]]) {
        NSMutableArray *a = [NSMutableArray new];
        for (id x in (NSArray *)v) [a addObject:jsonable(x)];
        return a;
    }
    if ([v isKindOfClass:[NSData class]]) {
        NSString *s = [[NSString alloc] initWithData:v encoding:NSUTF8StringEncoding];
        return s ?: [NSString stringWithFormat:@"<data %luB>", (unsigned long)[(NSData *)v length]];
    }
    // block 等
    NSString *desc = [NSString stringWithFormat:@"%@", v];
    if (desc.length > 200) desc = [desc substringToIndex:200];
    return desc;
}

#pragma mark - request swizzle

typedef void (*ReqImp)(id, SEL, id, id, id);

static ReqImp orig_req_legacy = NULL;
static ReqImp orig_req_turbo = NULL;

static void dumpRequest(id self, SEL cmd, id params, id resolve, id reject, const char *tag) {
    gReqCount++;
    L(@"[%s] request #%d params=%@", tag, gReqCount, [params isKindOfClass:[NSDictionary class]] ? @"dict" : NSStringFromClass([params class]));
    NSMutableDictionary *rec = [NSMutableDictionary new];
    [rec setObject:@(tag ?: "") forKey:@"entry"];
    [rec setObject:@((long long)([[NSDate date] timeIntervalSince1970]*1000)) forKey:@"ts"];
    [rec setObject:jsonable(params) forKey:@"params"];
    // 单独摘出关键字段，便于快速看
    if ([params isKindOfClass:[NSDictionary class]]) {
        NSDictionary *pd = (NSDictionary *)params;
        [rec setObject:[pd objectForKey:@"url"] ?: @"" forKey:@"url"];
        [rec setObject:[pd objectForKey:@"method"] ?: @"" forKey:@"method"];
        [rec setObject:[pd objectForKey:@"baseURL"] ?: @"" forKey:@"baseURL"];
    }
    appendLine(@"mrn_req.jsonl", rec);
}

static void my_req_legacy(id self, SEL _cmd, id params, id resolve, id reject) {
    dumpRequest(self, _cmd, params, resolve, reject, "MRNNetworkModule");
    if (orig_req_legacy) orig_req_legacy(self, _cmd, params, resolve, reject);
}
static void my_req_turbo(id self, SEL _cmd, id params, id resolve, id reject) {
    dumpRequest(self, _cmd, params, resolve, reject, "MRNNetworkTurboModule");
    if (orig_req_turbo) orig_req_turbo(self, _cmd, params, resolve, reject);
}

#pragma mark - handlerResult swizzle (响应)

typedef void (*HResImp)(id, SEL, id, id, ...);
static HResImp orig_hres_legacy = NULL;   // handlerResult:error:resolver:rejecter:  2 objs + 2 blocks
static HResImp orig_hres_turbo = NULL;    // handlerResult:error:uniqueId:resolve:reject:

static void dumpResult(id self, SEL cmd, id result, id error, const char *tag) {
    gResCount++;
    NSMutableDictionary *rec = [NSMutableDictionary new];
    [rec setObject:@(tag ?: "") forKey:@"entry"];
    [rec setObject:@((long long)([[NSDate date] timeIntervalSince1970]*1000)) forKey:@"ts"];
    [rec setObject:jsonable(result) forKey:@"result"];
    [rec setObject:jsonable(error) forKey:@"error"];
    appendLine(@"mrn_res.jsonl", rec);
    L(@"[%s] result #%d result=%@ error=%@", tag, gResCount,
      [[jsonable(result) description] substringToIndex:MIN(300,[[jsonable(result) description] length])], error ?: @"nil");
}

// 旧版：handlerResult:error:resolver:rejecter:  (id,id,block,block)
static void my_hres_legacy(id self, SEL _cmd, id result, id error, id resolver, id rejecter) {
    dumpResult(self, _cmd, result, error, "MRNNetworkModule");
    if (orig_hres_legacy) ((void(*)(id,SEL,id,id,id,id))orig_hres_legacy)(self, _cmd, result, error, resolver, rejecter);
}
// Turbo：handlerResult:error:uniqueId:resolve:reject:  (id,id,id,block,block)
static void my_hres_turbo(id self, SEL _cmd, id result, id error, id uniqueId, id resolve, id reject) {
    dumpResult(self, _cmd, result, error, "MRNNetworkTurboModule");
    if (orig_hres_turbo) ((void(*)(id,SEL,id,id,id,id,id))orig_hres_turbo)(self, _cmd, result, error, uniqueId, resolve, reject);
}

#pragma mark - install

static void swizzle(Class cls, SEL sel, IMP newImp, IMP *origOut, const char *label) {
    if (!cls) { L(@"swizzle %s: NO CLASS", label); return; }
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) { L(@"swizzle %s: NO METHOD %@", label, NSStringFromSelector(sel)); return; }
    IMP orig = method_getImplementation(m);
    if (orig == newImp) { L(@"swizzle %s: already", label); return; }
    *origOut = (IMP)orig;
    method_setImplementation(m, newImp);
    L(@"swizzle %s OK sel=%@ orig=%p", label, NSStringFromSelector(sel), orig);
}

// 修复 clone 因缺 Siri entitlement 导致的启动崩溃：
// Intents +[INPreferences siriAuthorizationStatus] 内部会
// assertThisProcessHasSiriEntitlement，TrollStore 签名的 clone 没有该 entitlement → abort(SIGABRT)。
// 直接返回 0（SiriNotDetermined/拒绝），绕过断言。必须在 constructor 立即装，早于 App 启动检查。
static int my_siriStatus(id self, SEL cmd) {
    L(@"siriAuthorizationStatus hooked -> 0");
    return 0;
}
static void fixSiri(void) {
    Class prefs = NSClassFromString(@"INPreferences");
    if (!prefs) { L(@"fixSiri: no INPreferences class"); return; }
    SEL sel = NSSelectorFromString(@"siriAuthorizationStatus");
    Method m = class_getClassMethod(prefs, sel);
    if (!m) { L(@"fixSiri: no class method"); return; }
    method_setImplementation(m, (IMP)my_siriStatus);
    L(@"fixSiri OK");
}

static void install(void) {
    L(@"=== MtMrnProbe install ===");
    swizzle(NSClassFromString(@"MRNNetworkModule"),
            @selector(request:resolver:rejecter:), (IMP)my_req_legacy, (IMP*)&orig_req_legacy, "req_legacy");
    swizzle(NSClassFromString(@"MRNNetworkTurboModule"),
            @selector(request:resolve:reject:), (IMP)my_req_turbo, (IMP*)&orig_req_turbo, "req_turbo");
    swizzle(NSClassFromString(@"MRNNetworkModule"),
            NSSelectorFromString(@"handlerResult:error:resolver:rejecter:"), (IMP)my_hres_legacy, (IMP*)&orig_hres_legacy, "hres_legacy");
    swizzle(NSClassFromString(@"MRNNetworkTurboModule"),
            NSSelectorFromString(@"handlerResult:error:uniqueId:resolve:reject:"), (IMP)my_hres_turbo, (IMP*)&orig_hres_turbo, "hres_turbo");
    L(@"install done. req=%d res=%d", gReqCount, gResCount);
}

// 纯 C 启动标记：dylib 一被 dyld 加载就落盘，不依赖 Foundation / swizzle。
// 写到多个位置，确保 WebDAV 至少能读到一个，用于一锤定音判断"加载了没"。
static void writeBootMarker(void) {
    const char *paths[] = {
        "/tmp/mrn_loaded.marker",
        "/var/mobile/Documents/mrn_loaded.marker",
        NULL
    };
    // dylib 自身所在目录（Frameworks/）——用 _DYLD 拿不到，写死常见容器路径兜底
    for (int i = 0; paths[i]; i++) {
        FILE *f = fopen(paths[i], "w");
        if (f) {
            fprintf(f, "MtMrnProbe dylib LOADED pid=%d ts=%ld\n",
                    (int)getpid(), (long)time(NULL));
            fclose(f);
        }
    }
    // 也写到 App 沙盒 Documents（相对路径展开）
    @autoreleasepool {
        NSString *doc = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        if (doc) {
            NSString *mp = [doc stringByAppendingPathComponent:@"mrn_loaded.marker"];
            [@"MtMrnProbe dylib LOADED\n" writeToFile:mp atomically:YES
                encoding:NSUTF8StringEncoding error:nil];
        }
    }
}

__attribute__((constructor)) static void ctor(void) {
    writeBootMarker();   // 第一件事：无条件留加载标记
    @autoreleasepool { fixSiri(); }  // 立即修 Siri entitlement 崩溃，早于 App 启动检查
    // 延迟 3s，等 RN bridge 初始化后再 swizzle（类需已加载）
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3*NSEC_PER_SEC), dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT,0), ^{
        install();
    });
    // 兜底：再延迟 10s 装一次（幂等）
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 10*NSEC_PER_SEC), dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT,0), ^{
        install();
    });
}
