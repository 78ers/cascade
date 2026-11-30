import json
from pathlib import Path
from types import SimpleNamespace

from cascade import selfcheck, vpn
from cascade.config import Client, Config, ExitServer


def _cfg(**ex_kw):
    d = dict(id="E", location="EST", ip="192.0.2.1", vpn_port=8454, vpn_sni="own.example",
             vpn_sni_legacy=["ya.ru", "vk.com"], vpn_dest="vk.com",
             reality_private_key="PK", reality_public_key="PUB", reality_short_id="SID")
    d.update(ex_kw)
    ex = ExitServer(**d)
    return Config(exit_servers=[ex], clients=[Client(id="1", name="est", uuid="U")]), ex


class FakeConn:
    def __init__(self, active="active", live="", dest_code="200", probe_out="20000"):
        self.active, self.live, self.dest_code, self.probe_out = active, live, dest_code, probe_out
        self.written, self.calls = [], []

    def run(self, cmd, timeout=30, **kw):
        self.calls.append(cmd)
        if "is-active" in cmd:
            out = self.active
        elif cmd.startswith("cat "):
            out = self.live
        elif "xray run" in cmd:
            out = self.probe_out
        elif "http_code" in cmd:
            out = self.dest_code
        else:
            out = ""
        return SimpleNamespace(returncode=0, stdout=out, stderr="")

    def write_file(self, local, remote):
        self.written.append(Path(local).read_text())
        return True


def test_probe_names_every_name_with_live_port():
    cfg, ex = _cfg()
    conn = FakeConn()
    res = selfcheck.probe_names(conn, ex, cfg)
    assert res == {"own.example": True, "ya.ru": True, "vk.com": True}
    sent = [json.loads(t) for t in conn.written]
    assert [s["outbounds"][0]["streamSettings"]["realitySettings"]["serverName"] for s in sent] == ["own.example", "ya.ru", "vk.com"]
    assert all(s["outbounds"][0]["settings"]["vnext"][0]["port"] == 8454 for s in sent)


def test_probe_names_failure_when_no_bytes():
    cfg, ex = _cfg()
    assert selfcheck.probe_names(FakeConn(probe_out="0"), ex, cfg) == {"own.example": False, "ya.ru": False, "vk.com": False}


def test_check_exit_ok():
    cfg, ex = _cfg()
    assert selfcheck.check_exit(FakeConn(live=vpn.exit_config_json(ex, cfg.clients)), ex, cfg) == []


def test_check_exit_problems():
    cfg, ex = _cfg()
    live = vpn.exit_config_json(ex, cfg.clients)
    assert selfcheck.check_exit(FakeConn(active="inactive"), ex, cfg) == ["xray_inactive"]
    assert "config_diverged" in selfcheck.check_exit(FakeConn(live="{}"), ex, cfg)
    assert selfcheck.check_exit(FakeConn(live=live, dest_code="000"), ex, cfg) == ["dest_down"]
    assert selfcheck.check_exit(FakeConn(live=live, probe_out="0"), ex, cfg) == ["names:own.example,ya.ru,vk.com"]


def test_plan_priority():
    assert selfcheck.plan(["xray_inactive"]) == "restart"
    assert selfcheck.plan(["config_diverged", "dest_down"]) == "rebuild"
    assert selfcheck.plan(["dest_down", "names:ya.ru"]) == "dest"
    assert selfcheck.plan(["names:ya.ru"]) == "human"


def test_exit_config_json_is_what_rebuild_writes():
    cfg, ex = _cfg()
    conn = FakeConn()
    vpn._rebuild_xray(conn, ex, cfg.clients)
    assert conn.written == [vpn.exit_config_json(ex, cfg.clients)]
    rs = json.loads(conn.written[0])["inbounds"][0]["streamSettings"]["realitySettings"]
    assert rs["dest"] == "vk.com:443" and rs["serverNames"] == ["own.example", "ya.ru", "vk.com"]
