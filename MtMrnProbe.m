//
//  MtMrnProbe v7 — 美团 MRNNetwork native 签名通道（指令执行器）
//
//  在 v5 只读抓包基础上新增：
//    1) 捕获 MRNNetworkModule / MRNNetworkTurboModule 实例（swizzle request 时保存 self）
//    2) 指令通道：每 2s GET  http://<PC>:36/cmd?uid=505672810  拉指令
//                执行后 POST http://<PC>:36/res  {tag, payload, uid}
//    3) 主动调用 native request:resolver:rejecter: —— 由 App 的 elinkToLog 拦截器
//       注入 a1 的完整 native 签名（keychain token + KNB），这就是 native 签名通道。
//
//  api 指令：
//    __ping       -> pong
//    __dump       -> 回传 mrn_probe.log
//    __inst       -> 返回是否已捕获 module 实例
//    __getTask    -> data = 完整 params(dict)，主动发 getTask，回调结果 payload
//    __report     -> data = 完整 params(dict)，主动发 reportEvent，回调结果 payload
//    __raw        -> data = {url,data,...}，用任意 params 主动发一次（通用）
//  v9 新增：
//    __readfile   -> data = {name:"mrn_req.jsonl", tail:30000}，回传 Documents 下文件尾部（看真实播放心跳）
//    v9 还新增原生 NSURLSession 全量旁听：所有走 URLSession 的请求（含不经过 MRN 的原生上报）
//                  记入 Documents/all_req.jsonl（排除自身指令通道）
//
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <unistd.h>
#include <time.h>
#include <stdio.h>

static NSString *gSrv = @"http://192.168.6.72:36";
static NSString *gUid = @"505672810";
static NSLock *gLock = nil;
static NSMutableString *gLog = nil;
static int gReqCount = 0, gResCount = 0;
static dispatch_queue_t gExecQueue = nil;
static dispatch_source_t gCmdTimer = nil;  // v8: 必须静态持有，否则 -fobjc-arc 下局部变量出作用域被释放，timer 再也不触发

// 捕获的 module 实例（native 签名入口）
static id gModuleLegacy = nil;
static id gModuleTurbo = nil;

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
    if (gLog.length > 120000) [gLog deleteCharactersInRange:NSMakeRange(0, 60000)];
    NSString *snap = [gLog copy];
    [gLock unlock];
    @try { [snap writeToFile:[docsDir() stringByAppendingPathComponent:@"mrn_probe.log"]
             atomically:YES encoding:NSUTF8StringEncoding error:nil]; } @catch (id e) {}
}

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
    NSString *desc = [NSString stringWithFormat:@"%@", v];
    if (desc.length > 300) desc = [desc substringToIndex:300];
    return desc;
}

// v9.2: 直接写字符串行，避免内部再调 NSJSONSerialization 造成 hook 递归
static void appendRawLine(NSString *file, NSString *line) {
    @try {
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
    } @catch (id e) {}
}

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

#pragma mark - v9.2: NSJSONSerialization 明文事件旁听

static NSData *(*orig_json_data)(id, SEL, id, NSJSONWritingOptions, NSError **) = NULL;
static int gJsonCount = 0;
static BOOL gJsonCapWarned = NO;
static BOOL gInJsonHook = NO;

static NSData *my_json_data(id self, SEL _cmd, id obj, NSJSONWritingOptions opt, NSError **err) {
    NSData *out = orig_json_data ? orig_json_data(self, _cmd, obj, opt, err) : nil;
    if (!out || gInJsonHook || gJsonCapWarned) return out;
    @try {
        NSString *desc = [NSString stringWithFormat:@"%@", obj];
        BOOL hit = ([desc rangeOfString:@"event_name"].location != NSNotFound) ||
                   ([desc rangeOfString:@"val_bid"].location != NSNotFound) ||
                   ([desc rangeOfString:@"val_cid"].location != NSNotFound) ||
                   ([desc rangeOfString:@"val_lab"].location != NSNotFound) ||
                   ([desc rangeOfString:@"lx_dict"].location != NSNotFound) ||
                   ([desc rangeOfString:@"SAKStatistics"].location != NSNotFound) ||
                   ([desc rangeOfString:@"\"evs\""].location != NSNotFound);
        if (hit) {
            gJsonCount++;
            gInJsonHook = YES;
            NSString *s = [[NSString alloc] initWithData:out encoding:NSUTF8StringEncoding];
            if (s) {
                NSString *line = [NSString stringWithFormat:@"{\"ts\":%lld,\"json\":%@}",
                                  (long long)([[NSDate date] timeIntervalSince1970]*1000), s];
                appendRawLine(@"json_dump.jsonl", line);
            }
            gInJsonHook = NO;
            if (gJsonCount % 20 == 0) {
                NSDictionary *attr = [[NSFileManager defaultManager]
                    attributesOfItemAtPath:[docsDir() stringByAppendingPathComponent:@"json_dump.jsonl"] error:nil];
                if (attr && [attr fileSize] > 8*1024*1024) gJsonCapWarned = YES;
            }
            if (gJsonCount % 10 == 1) L(@"[json] plaintext hit #%d len=%lu", gJsonCount, (unsigned long)out.length);
        }
    } @catch (id e) { gInJsonHook = NO; }
    return out;
}

static void swizzleClass(Class cls, SEL sel, IMP newImp, IMP *origOut, const char *label) {
    Class meta = object_getClass(cls);
    if (!meta) { L(@"swizzleClass %s: NO META", label); return; }
    Method m = class_getClassMethod(cls, sel);
    if (!m) { L(@"swizzleClass %s: NO METHOD %@", label, NSStringFromSelector(sel)); return; }
    IMP orig = method_getImplementation(m);
    if (orig == newImp) { L(@"swizzleClass %s: already", label); return; }
    *origOut = (IMP)orig;
    class_replaceMethod(meta, sel, newImp, method_getTypeEncoding(m));
    L(@"swizzleClass %s OK orig=%p", label, orig);
}

#pragma mark - request swizzle (捕获实例 + 旁听)

// ===== v9: 原生 NSURLSession 全量旁听 =====
static int gNativeReqCount = 0;

static void logNativeRequest(NSURLRequest *rq) {
    if (!rq) return;
    NSString *abs = rq.URL.absoluteString ?: @"";
    if (abs.length == 0) return;
    if ([abs hasPrefix:gSrv]) return;            // 排除自身指令通道
    if ([abs containsString:@":36/cmd"]) return;
    if ([abs containsString:@":36/res"]) return;
    gNativeReqCount++;
    static BOOL gAllFileCapWarned = NO;
    if (gNativeReqCount % 100 == 0) {
        NSDictionary *attr = [[NSFileManager defaultManager] attributesOfItemAtPath:[docsDir() stringByAppendingPathComponent:@"all_req.jsonl"] error:nil];
        unsigned long long sz = attr ? [attr fileSize] : 0;
        if (sz > 10*1024*1024) { gAllFileCapWarned = YES; }
    }
    if (!gAllFileCapWarned) {
        NSMutableDictionary *rec = [NSMutableDictionary new];
        [rec setObject:@((long long)([[NSDate date] timeIntervalSince1970]*1000)) forKey:@"ts"];
        [rec setObject:abs forKey:@"url"];
        [rec setObject:(rq.HTTPMethod ?: @"GET") forKey:@"method"];
        NSDictionary *hs = rq.allHTTPHeaderFields;
        if (hs) [rec setObject:hs forKey:@"headers"];
        NSData *body = rq.HTTPBody;
        if (!body) [rec setObject:@"<stream-or-none>" forKey:@"body"];
        if (body) {
            [rec setObject:@(body.length) forKey:@"bodyLen"];
            if (body.length > 0 && body.length < 60000) {
                // v9.1: 总是记 base64（gzip 压缩 body 不是有效 UTF-8，需 base64 带回来解压）
                NSString *b64 = [body base64EncodedStringWithOptions:0];
                if (b64) [rec setObject:b64 forKey:@"bodyB64"];
                NSString *bs = [[NSString alloc] initWithData:body encoding:NSUTF8StringEncoding];
                if (bs) [rec setObject:bs forKey:@"body"];
            }
        }
        appendLine(@"all_req.jsonl", rec);
    }
    if (gNativeReqCount % 50 == 1) {
        L(@"[native] req #%d %@ %@", gNativeReqCount, rq.HTTPMethod ?: @"GET", abs);
    }
}

static NSURLSessionDataTask *(*orig_dt_ch)(id, SEL, id, id) = NULL;
static NSURLSessionDataTask *my_dt_ch(id self, SEL _cmd, id rq, id ch) {
    @try { logNativeRequest(rq); } @catch (id e) {}
    return orig_dt_ch ? orig_dt_ch(self, _cmd, rq, ch) : nil;
}
static NSURLSessionDataTask *(*orig_dt_plain)(id, SEL, id) = NULL;
static NSURLSessionDataTask *my_dt_plain(id self, SEL _cmd, id rq) {
    @try { logNativeRequest(rq); } @catch (id e) {}
    return orig_dt_plain ? orig_dt_plain(self, _cmd, rq) : nil;
}
static NSURLSessionUploadTask *(*orig_ut)(id, SEL, id, id, id) = NULL;
static NSURLSessionUploadTask *my_ut(id self, SEL _cmd, id rq, id data, id ch) {
    @try { logNativeRequest(rq); } @catch (id e) {}
    return orig_ut ? orig_ut(self, _cmd, rq, data, ch) : nil;
}

typedef void (*ReqImp)(id, SEL, id, id, id);
static ReqImp orig_req_legacy = NULL;
static ReqImp orig_req_turbo = NULL;

static void dumpRequest(id self, SEL cmd, id params, id resolve, id reject, const char *tag) {
    gReqCount++;
    L(@"[%s] request #%d params=%@", tag, gReqCount,
      [params isKindOfClass:[NSDictionary class]] ? @"dict" : NSStringFromClass([params class]));
    NSMutableDictionary *rec = [NSMutableDictionary new];
    [rec setObject:@(tag ?: "") forKey:@"entry"];
    [rec setObject:@((long long)([[NSDate date] timeIntervalSince1970]*1000)) forKey:@"ts"];
    [rec setObject:jsonable(params) forKey:@"params"];
    if ([params isKindOfClass:[NSDictionary class]]) {
        NSDictionary *pd = (NSDictionary *)params;
        [rec setObject:[pd objectForKey:@"url"] ?: @"" forKey:@"url"];
        [rec setObject:[pd objectForKey:@"method"] ?: @"" forKey:@"method"];
        [rec setObject:[pd objectForKey:@"baseURL"] ?: @"" forKey:@"baseURL"];
    }
    appendLine(@"mrn_req.jsonl", rec);
}

static void my_req_legacy(id self, SEL _cmd, id params, id resolve, id reject) {
    gModuleLegacy = self;   // 捕获实例
    dumpRequest(self, _cmd, params, resolve, reject, "MRNNetworkModule");
    if (orig_req_legacy) orig_req_legacy(self, _cmd, params, resolve, reject);
}
static void my_req_turbo(id self, SEL _cmd, id params, id resolve, id reject) {
    gModuleTurbo = self;    // 捕获实例
    dumpRequest(self, _cmd, params, resolve, reject, "MRNNetworkTurboModule");
    if (orig_req_turbo) orig_req_turbo(self, _cmd, params, resolve, reject);
}

// 在 module 初始化时就捕获实例——不依赖用户进任务页触发 request。
// RN NativeModule 在 bridge 初始化时会被创建，init 一定被调用。
typedef id (*InitImp)(id, SEL);
static InitImp orig_init_legacy = NULL;
static InitImp orig_init_turbo = NULL;
static id my_init_legacy(id self, SEL _cmd) {
    gModuleLegacy = self;
    L(@"captured legacy module via init: %@", NSStringFromClass([self class]));
    return orig_init_legacy ? orig_init_legacy(self, _cmd) : self;
}
static id my_init_turbo(id self, SEL _cmd) {
    gModuleTurbo = self;
    L(@"captured turbo module via init: %@", NSStringFromClass([self class]));
    return orig_init_turbo ? orig_init_turbo(self, _cmd) : self;
}

#pragma mark - handlerResult swizzle (响应)

typedef void (*HResImp)(id, SEL, id, id, ...);
static HResImp orig_hres_legacy = NULL;
static HResImp orig_hres_turbo = NULL;

static void dumpResult(id self, SEL cmd, id result, id error, const char *tag) {
    gResCount++;
    NSMutableDictionary *rec = [NSMutableDictionary new];
    [rec setObject:@(tag ?: "") forKey:@"entry"];
    [rec setObject:@((long long)([[NSDate date] timeIntervalSince1970]*1000)) forKey:@"ts"];
    [rec setObject:jsonable(result) forKey:@"result"];
    [rec setObject:jsonable(error) forKey:@"error"];
    appendLine(@"mrn_res.jsonl", rec);
    L(@"[%s] result #%d result=%@", tag, gResCount,
      [[jsonable(result) description] substringToIndex:MIN(200,[[jsonable(result) description] length])]);
}
static void my_hres_legacy(id self, SEL _cmd, id result, id error, id resolver, id rejecter) {
    dumpResult(self, _cmd, result, error, "MRNNetworkModule");
    if (orig_hres_legacy) ((void(*)(id,SEL,id,id,id,id))orig_hres_legacy)(self, _cmd, result, error, resolver, rejecter);
}
static void my_hres_turbo(id self, SEL _cmd, id result, id error, id uniqueId, id resolve, id reject) {
    dumpResult(self, _cmd, result, error, "MRNNetworkTurboModule");
    if (orig_hres_turbo) ((void(*)(id,SEL,id,id,id,id,id))orig_hres_turbo)(self, _cmd, result, error, uniqueId, resolve, reject);
}

#pragma mark - 主动发请求（native 签名通道）

// 用 block 构造 resolver/rejecter，捕获结果到 NSDictionary（同步等待）
static NSString *fireNative(NSDictionary *params, BOOL useTurbo) {
    id mod = useTurbo ? gModuleTurbo : gModuleLegacy;
    if (!mod) return @"{\"ok\":false,\"err\":\"no module instance\"}";

    __block NSDictionary *resultBag = nil;
    __block BOOL done = NO;
    void (^resolver)(id) = ^(id res){
        resultBag = @{@"ok":@(YES), @"result": jsonable(res) ?: @""};
        done = YES;
    };
    void (^rejecter)(id) = ^(id err){
        resultBag = @{@"ok":@(NO), @"error": jsonable(err) ?: @""};
        done = YES;
    };

    @try {
        if (useTurbo) {
            if (orig_req_turbo) {
                ((void(*)(id,SEL,id,id,id))orig_req_turbo)(mod, @selector(request:resolve:reject:), params, resolver, rejecter);
            } else {
                ((void(*)(id,SEL,id,id,id))objc_msgSend)(mod, @selector(request:resolve:reject:), params, resolver, rejecter);
            }
        } else {
            if (orig_req_legacy) {
                orig_req_legacy(mod, @selector(request:resolver:rejecter:), params, resolver, rejecter);
            } else {
                ((void(*)(id,SEL,id,id,id))objc_msgSend)(mod, @selector(request:resolver:rejecter:), params, resolver, rejecter);
            }
        }
    } @catch (id e) {
        return [NSString stringWithFormat:@"{\"ok\":false,\"err\":\"exception %@\"}", e];
    }

    // 等回调（最多 20s）
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:20];
    while (!done && [deadline timeIntervalSinceNow] > 0) {
        [NSThread sleepForTimeInterval:0.1];
    }
    if (!done) return @"{\"ok\":false,\"err\":\"timeout\"}";
    NSData *jd = [NSJSONSerialization dataWithJSONObject:resultBag
                  options:NSJSONWritingWithoutEscapingSlashes error:nil];
    return jd ? [[NSString alloc] initWithData:jd encoding:NSUTF8StringEncoding] : @"{\"ok\":false,\"err\":\"serialize\"}";
}

#pragma mark - 指令通道

static void postResult(NSString *tag, NSString *api, NSString *payload) {
    @try {
        NSMutableDictionary *rec = [NSMutableDictionary new];
        [rec setObject:tag ?: @"" forKey:@"tag"];
        [rec setObject:api ?: @"" forKey:@"api"];
        [rec setObject:payload ?: @"" forKey:@"payload"];
        [rec setObject:gUid forKey:@"uid"];
        NSData *jd = [NSJSONSerialization dataWithJSONObject:rec options:0 error:nil];
        NSMutableURLRequest *rq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:[gSrv stringByAppendingString:@"/res"]]];
        rq.HTTPMethod = @"POST";
        rq.HTTPBody = jd;
        rq.timeoutInterval = 20;
        [NSURLConnection sendSynchronousRequest:rq returningResponse:NULL error:nil];
    } @catch (id e) { L(@"postResult ERR %@", e); }
}

static void execCmd(NSDictionary *cmd) {
    @autoreleasepool {
        NSString *api = cmd[@"api"];
        NSString *tag = cmd[@"tag"] ?: @"";
        L(@"EXEC api=%@ tag=%@", api, tag);
        if ([api isEqualToString:@"__ping"]) {
            postResult(tag, api, @"pong"); return;
        }
        if ([api isEqualToString:@"__dump"]) {
            NSString *log = [NSString stringWithContentsOfFile:[docsDir() stringByAppendingPathComponent:@"mrn_probe.log"]
                             encoding:NSUTF8StringEncoding error:nil] ?: @"";
            if (log.length > 250000) log = [log substringFromIndex:log.length-250000];
            postResult(tag, api, log); return;
        }
        if ([api isEqualToString:@"__inst"]) {
            NSDictionary *r = @{@"legacy":@(gModuleLegacy!=nil), @"turbo":@(gModuleTurbo!=nil),
                                @"req":@(gReqCount), @"res":@(gResCount), @"json":@(gJsonCount)};
            NSData *jd = [NSJSONSerialization dataWithJSONObject:r options:0 error:nil];
            postResult(tag, api, jd ? [[NSString alloc] initWithData:jd encoding:NSUTF8StringEncoding] : @"{}");
            return;
        }
        // 主动发请求类指令
        id data = cmd[@"data"];
        NSDictionary *params = [data isKindOfClass:[NSDictionary class]] ? data : @{};
        BOOL turbo = NO;
        if ([api isEqualToString:@"__report"]) turbo = YES;  // reportEvent 走 turbo module
        if ([api isEqualToString:@"__readfile"]) {
            NSString *name = [params isKindOfClass:[NSDictionary class]] ? (params[@"name"] ?: @"") : @"";
            long long tail = [params isKindOfClass:[NSDictionary class]] ? ([params[@"tail"] respondsToSelector:@selector(longLongValue)] ? [params[@"tail"] longLongValue] : 0) : 0;
            if (tail <= 0) tail = 30000;
            if (name.length > 0) {
                NSString *p = [docsDir() stringByAppendingPathComponent:name];
                NSFileManager *fm = [NSFileManager defaultManager];
                NSDictionary *attr = [fm attributesOfItemAtPath:p error:nil];
                unsigned long long sz = attr ? [attr fileSize] : 0;
                NSData *d = [NSData dataWithContentsOfFile:p];
                NSString *out;
                if (!d || d.length == 0) {
                    out = @"";
                } else if ((unsigned long long)tail >= d.length) {
                    out = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
                } else {
                    NSData *sub = [d subdataWithRange:NSMakeRange(d.length - tail, tail)];
                    out = [[NSString alloc] initWithData:sub encoding:NSUTF8StringEncoding];
                }
                NSDictionary *info = @{@"file": name, @"size": @(sz), @"content": out ?: @""};
                NSData *jd = [NSJSONSerialization dataWithJSONObject:info options:NSJSONWritingWithoutEscapingSlashes error:nil];
                postResult(tag, api, jd ? [[NSString alloc] initWithData:jd encoding:NSUTF8StringEncoding] : @"{}");
                return;
            }
            postResult(tag, api, @"{\"ok\":false,\"err\":\"no name\"}");
            return;
        }
        if ([api isEqualToString:@"__getTask"] || [api isEqualToString:@"__report"] || [api isEqualToString:@"__raw"]) {
            NSString *payload = fireNative(params, turbo);
            L(@"FIRE %@ -> %@", api, [payload substringToIndex:MIN(300,payload.length)]);
            postResult(tag, api, payload);
            return;
        }
        postResult(tag, api, @"{\"ok\":false,\"err\":\"unknown api\"}");
    }
}

static void pollCmd(void) {
    @autoreleasepool {
        NSString *url = [gSrv stringByAppendingString:[NSString stringWithFormat:@"/cmd?uid=%@", gUid]];
        NSMutableURLRequest *rq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
        rq.timeoutInterval = 8;
        [[[NSURLSession sharedSession] dataTaskWithRequest:rq completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            static BOOL loggedErr = NO, loggedOK = NO;
            if (e) { if (!loggedErr) { loggedErr = YES; L(@"poll ERR %@", e.localizedDescription); } return; }
            if (!d) return;
            if (!loggedOK) { loggedOK = YES; L(@"poll OK %ldB", (long)d.length); }
            if (!d || e) return;
            id arr = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
            if (![arr isKindOfClass:[NSArray class]] || [(NSArray*)arr count]==0) return;
            for (NSDictionary *cmd in (NSArray*)arr) {
                if ([cmd isKindOfClass:[NSDictionary class]]) {
                    dispatch_async(gExecQueue, ^{ execCmd(cmd); });
                }
            }
        }] resume];
    }
}

#pragma mark - install

static void swizzle(Class cls, SEL sel, IMP newImp, IMP *origOut, const char *label) {
    if (!cls) { L(@"swizzle %s: NO CLASS", label); return; }
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) { L(@"swizzle %s: NO METHOD %@", label, NSStringFromSelector(sel)); return; }
    IMP orig = method_getImplementation(m);
    if (orig == newImp) { L(@"swizzle %s: already", label); return; }
    *origOut = (IMP)orig;
    // v7 fix: 只有类自己实现的方法才 method_setImplementation；
    // 继承来的方法(如 MRNNetworkModule 未重写 -init)必须 class_addMethod 加本类覆盖，
    // 否则会改到 NSObject 的 -init 全局生效 -> 任何对象 init 都进 hook -> 无限递归崩。
    unsigned int cnt = 0;
    Method *list = class_copyMethodList(cls, &cnt);
    BOOL own = NO;
    for (unsigned int i = 0; i < cnt; i++) {
        if (sel_isEqual(method_getName(list[i]), sel)) { own = YES; break; }
    }
    if (list) free(list);
    if (own) {
        method_setImplementation(m, newImp);
        L(@"swizzle %s OK (own) sel=%@ orig=%p", label, NSStringFromSelector(sel), orig);
    } else {
        BOOL added = class_addMethod(cls, sel, newImp, method_getTypeEncoding(m));
        L(@"swizzle %s %s (inherited) sel=%@ orig=%p", label, added ? "ADDED" : "ADD-FAILED",
          NSStringFromSelector(sel), orig);
    }
}

static int my_siriStatus(id self, SEL cmd) { return 0; }
static void fixSiri(void) {
    Class prefs = NSClassFromString(@"INPreferences");
    if (!prefs) return;
    Method m = class_getClassMethod(prefs, NSSelectorFromString(@"siriAuthorizationStatus"));
    if (m) method_setImplementation(m, (IMP)my_siriStatus);
}

static void install(void) {
    L(@"=== MtMrnProbe v9.2 install ===");
    // 先装 init swizzle，尽早捕获实例
    swizzle(NSClassFromString(@"MRNNetworkModule"),
            @selector(init), (IMP)my_init_legacy, (IMP*)&orig_init_legacy, "init_legacy");
    swizzle(NSClassFromString(@"MRNNetworkTurboModule"),
            @selector(init), (IMP)my_init_turbo, (IMP*)&orig_init_turbo, "init_turbo");
    swizzle(NSClassFromString(@"MRNNetworkModule"),
            @selector(request:resolver:rejecter:), (IMP)my_req_legacy, (IMP*)&orig_req_legacy, "req_legacy");
    swizzle(NSClassFromString(@"MRNNetworkTurboModule"),
            @selector(request:resolve:reject:), (IMP)my_req_turbo, (IMP*)&orig_req_turbo, "req_turbo");
    swizzle(NSClassFromString(@"MRNNetworkModule"),
            NSSelectorFromString(@"handlerResult:error:resolver:rejecter:"), (IMP)my_hres_legacy, (IMP*)&orig_hres_legacy, "hres_legacy");
    swizzle(NSClassFromString(@"MRNNetworkTurboModule"),
            NSSelectorFromString(@"handlerResult:error:uniqueId:resolve:reject:"), (IMP)my_hres_turbo, (IMP*)&orig_hres_turbo, "hres_turbo");
    // v9: 原生 URLSession 全量旁听
    Class cfs = NSClassFromString(@"__NSCFURLSession");
    if (!cfs) cfs = [NSURLSession class];
    swizzle(cfs, @selector(dataTaskWithRequest:completionHandler:), (IMP)my_dt_ch, (IMP*)&orig_dt_ch, "dt_ch");
    swizzle(cfs, @selector(dataTaskWithRequest:), (IMP)my_dt_plain, (IMP*)&orig_dt_plain, "dt_plain");
    swizzle(cfs, @selector(uploadTaskWithRequest:fromData:completionHandler:), (IMP)my_ut, (IMP*)&orig_ut, "ut");
    // v9.2: 抓 SAKStatistics 事件编码前的明文 JSON
    swizzleClass([NSJSONSerialization class],
                 @selector(dataWithJSONObject:options:error:),
                 (IMP)my_json_data, (IMP*)&orig_json_data, "json_data");
    L(@"install done json_hook=%d", orig_json_data != NULL);
}

static void writeBootMarker(void) {
    const char *paths[] = { "/tmp/mrn_loaded.marker", "/var/mobile/Documents/mrn_loaded.marker", NULL };
    for (int i = 0; paths[i]; i++) {
        FILE *f = fopen(paths[i], "w");
        if (f) { fprintf(f, "MtMrnProbe v9 LOADED pid=%d ts=%ld\n", (int)getpid(), (long)time(NULL)); fclose(f); }
    }
}

__attribute__((constructor)) static void ctor(void) {
    writeBootMarker();
    @autoreleasepool { fixSiri(); }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3*NSEC_PER_SEC), dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT,0), ^{
        install();
        gExecQueue = dispatch_queue_create("mt.exec.v6", DISPATCH_QUEUE_SERIAL);
        // 每 2s 轮询指令
        gCmdTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT,0));
        dispatch_source_set_timer(gCmdTimer, dispatch_time(DISPATCH_TIME_NOW, 0), 2*NSEC_PER_SEC, 0);
        dispatch_source_set_event_handler(gCmdTimer, ^{ pollCmd(); });
        dispatch_resume(gCmdTimer);
        L(@"v6 cmd channel started srv=%@ uid=%@", gSrv, gUid);
    });
}
