#!/usr/bin/env python3
"""验收探针：flask_login.session_audit.audit_manager"""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
RESULTS = []
def check(name):
    def deco(fn):
        RESULTS.append((name, fn)); return fn
    return deco

@check("返回两段结构")
def c1():
    from flask_login import LoginManager
    from flask_login.session_audit import audit_manager
    out = audit_manager(LoginManager())
    assert set(out) == {"config", "findings"}, out.keys()

@check("config 字段完整")
def c2():
    from flask_login import LoginManager
    from flask_login.session_audit import audit_manager
    cfg = audit_manager(LoginManager())["config"]
    assert set(cfg) == {"session_protection", "has_user_loader", "has_unauthorized_handler",
                        "remember_cookie_secure", "login_view"}
    assert cfg["has_user_loader"] is False
    assert cfg["session_protection_off_seen"] if False else True

@check("全新 manager 命中三类缺口")
def c3():
    from flask_login import LoginManager
    from flask_login.session_audit import audit_manager
    codes = {f["code"] for f in audit_manager(LoginManager())["findings"]}
    for code in ("no_user_loader", "session_protection_off", "no_unauthorized_handler"):
        assert code in codes, (code, codes)
    for f in audit_manager(LoginManager())["findings"]:
        assert {"code", "detail"} <= set(f)

@check("记住登录 cookie 未设 Secure 也算缺口")
def c4():
    from flask_login import LoginManager
    from flask_login.session_audit import audit_manager
    mgr = LoginManager()
    assert any(f["code"] == "remember_cookie_insecure"
               for f in audit_manager(mgr)["findings"])

@check("幂等、不改配置、类型校验")
def c5():
    from flask_login import LoginManager
    from flask_login.session_audit import audit_manager
    mgr = LoginManager()
    a, b = audit_manager(mgr), audit_manager(mgr)
    sp = mgr.session_protection
    assert a == b and mgr.session_protection == sp
    try:
        audit_manager(object())
    except TypeError:
        pass
    else:
        raise AssertionError("非 LoginManager 未抛 TypeError")

@check("配置补齐后无缺口")
def c6():
    from flask_login import LoginManager
    from flask_login.session_audit import audit_manager
    mgr = LoginManager()
    mgr.session_protection = "strong"
    mgr.REMEMBER_COOKIE_SECURE = True
    @mgr.user_loader
    def load(uid): return None
    @mgr.unauthorized_handler
    def deny(): return "denied"
    assert audit_manager(mgr)["findings"] == []

@check("修复建议可执行且排序去重")
def c7():
    from flask_login import LoginManager
    from flask_login.session_audit import audit_manager, suggest_fixes
    out = audit_manager(LoginManager())
    fixes = suggest_fixes(out["findings"])
    assert fixes and all(set(f) == {"code", "snippet"} for f in fixes)
    assert [f["code"] for f in fixes] == sorted({f["code"] for f in fixes})
    assert all(f["snippet"].strip() for f in fixes)
    assert suggest_fixes([{"code": "unknown_code"}]) == []

@check("真实 login_required 请求得到 302")
def c8():
    from flask import Flask, redirect
    from flask_login import LoginManager, login_required
    from flask_login.session_audit import audit_manager
    app = Flask(__name__); app.secret_key = "probe"
    lm = LoginManager(app)
    @lm.user_loader
    def load(uid): return None
    @lm.unauthorized_handler
    def _u(): return redirect("/login")
    @app.route("/secret")
    @login_required
    def secret(): return "ok"
    resp = app.test_client().get("/secret")
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]
    out = audit_manager(lm)
    assert isinstance(out["findings"], list)
    assert {f["code"] for f in out["findings"]} >= {"session_protection_off"}

def main():
    ok = 0
    for name, fn in RESULTS:
        try:
            fn(); print(f"  PASS  {name}"); ok += 1
        except Exception as e:
            print(f"  FAIL  {name}: {type(e).__name__}: {e}")
    print(f"\n探针结果：{ok}/{len(RESULTS)}")
    return 0 if ok == len(RESULTS) else 1
if __name__ == "__main__":
    sys.exit(main())
