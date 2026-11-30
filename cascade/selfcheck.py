"""Самопроверка входа основного выхода (вызывается из `cascade --monitor`, cron раз в 10 минут на мосту).
Проверяет: Xray активен; конфиг на выходе равен конфигу из панели; адрес маскировки отвечает; каждое имя из serverNames проходит настоящим клиентом.
Лечит только при Config.selfcheck_heal=True, после двух неудач подряд и не чаще раза в час: перезапуск Xray, пересборка конфига из панели, смена адреса маскировки на запасной.
Без selfcheck_heal только пишет в журнал, что сделала бы. Остальные выходы не трогает."""
import json
import shlex
import tempfile
import time
from datetime import datetime
from pathlib import Path

from cascade import vpn
from cascade.config import primary_exit, save_config
from cascade.ssh import ServerConnection

LOG = Path("/var/log/cascade-selfcheck.log")
STATE = Path("/var/lib/cascade-selfcheck.json")
FALLBACK_DEST = ("ya.ru", "yandex.ru", "vk.com")
HEAL_PAUSE_S = 3600
FAILS_BEFORE_HEAL = 2
PROBE_BYTES = 20000
SOCKS_PORT = 10899
PROBE_REMOTE = "/root/selfcheck-probe.json"


def _log(msg: str) -> None:
    try:
        with LOG.open("a", encoding="utf-8") as f:
            f.write(f"{datetime.now():%F %T} {msg}\n")
    except OSError:
        pass


def _load_state() -> dict:
    try:
        return json.loads(STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_state(st: dict) -> None:
    try:
        STATE.write_text(json.dumps(st), encoding="utf-8")
    except OSError:
        pass


def probe_names(conn, ex, cfg) -> dict:
    """{имя: проходит ли}. Клиент на самом выходе подключается к живому входу с этим именем и скачивает PROBE_BYTES."""
    client = next((c for c in cfg.clients if c.enabled), None)
    if not client:
        return {}
    names = [ex.vpn_sni] + [n for n in ex.vpn_sni_legacy if n and n != ex.vpn_sni]
    url = f"https://speed.cloudflare.com/__down?bytes={PROBE_BYTES}"
    result = {}
    for name in names:
        conf = {
            "log": {"loglevel": "none"},
            "inbounds": [{"listen": "127.0.0.1", "port": SOCKS_PORT, "protocol": "socks", "settings": {"udp": False}}],
            "outbounds": [{"protocol": "vless",
                           "settings": {"vnext": [{"address": "127.0.0.1", "port": ex.vpn_port,
                                                   "users": [{"id": client.uuid, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
                           "streamSettings": {"network": "tcp", "security": "reality",
                                              "realitySettings": {"serverName": name, "fingerprint": cfg.fingerprint,
                                                                  "publicKey": ex.reality_public_key,
                                                                  "shortId": ex.reality_short_id, "spiderX": ""}}}],
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(conf, f)
            local = Path(f.name)
        try:
            uploaded = conn.write_file(local, PROBE_REMOTE)
        finally:
            local.unlink(missing_ok=True)
        if not uploaded:
            result[name] = False
            continue
        cmd = (f"/usr/local/bin/xray run -c {PROBE_REMOTE} >/dev/null 2>&1 & P=$!; sleep 2; "
               f"curl -s -o /dev/null --max-time 12 -w '%{{size_download}}' -x socks5h://127.0.0.1:{SOCKS_PORT} {shlex.quote(url)}; "
               f"kill $P 2>/dev/null; wait $P 2>/dev/null; rm -f {PROBE_REMOTE}")
        out = (conn.run(f"bash -c {shlex.quote(cmd)}", timeout=40).stdout or "").strip()
        result[name] = out.isdigit() and int(out) >= PROBE_BYTES
    return result


def dest_ok(conn, host: str) -> bool:
    out = (conn.run(f"curl -s -o /dev/null --max-time 8 -w '%{{http_code}}' {shlex.quote('https://' + host)}", timeout=20).stdout or "").strip()
    return out.isdigit() and out != "000"


def check_exit(conn, ex, cfg) -> list:
    """Список проблем: xray_inactive, config_diverged, dest_down, names:<имя,...>. Пусто — всё в порядке."""
    if (conn.run("systemctl is-active xray", timeout=15).stdout or "").strip() != "active":
        return ["xray_inactive"]
    problems = []
    live = conn.run(f"cat {vpn.REMOTE_CONFIG}", timeout=15).stdout or ""
    try:
        same = json.loads(live) == json.loads(vpn.exit_config_json(ex, cfg.clients))
    except ValueError:
        same = False
    if not same:
        problems.append("config_diverged")
    if not dest_ok(conn, ex.vpn_dest or ex.vpn_sni):
        problems.append("dest_down")
    bad = [n for n, ok in probe_names(conn, ex, cfg).items() if not ok]
    if bad:
        problems.append("names:" + ",".join(bad))
    return problems


def plan(problems: list) -> str:
    """Что чинить: restart | rebuild | dest | human (автоматически не чинится)."""
    if "xray_inactive" in problems:
        return "restart"
    if "config_diverged" in problems:
        return "rebuild"
    if "dest_down" in problems:
        return "dest"
    return "human"


def _heal(conn, ex, cfg, action: str) -> None:
    backup = f"cp -p {vpn.REMOTE_CONFIG} {vpn.REMOTE_CONFIG}.bak-selfcheck"
    if action == "restart":
        conn.run("systemctl restart xray", timeout=30)
    elif action == "rebuild":
        conn.run(backup, timeout=15)
        vpn._rebuild_xray(conn, ex, cfg.clients)
    elif action == "dest":
        current = ex.vpn_dest or ex.vpn_sni
        for d in FALLBACK_DEST:
            if d != current and dest_ok(conn, d):
                conn.run(backup, timeout=15)
                ex.vpn_dest = d
                vpn._rebuild_xray(conn, ex, cfg.clients)
                save_config(cfg)
                _log(f"адрес маскировки переключён на {d}")
                return
        _log("запасного адреса маскировки, который отвечает, нет")


def _run(cfg) -> None:
    ex = primary_exit(cfg)
    if not ex or not ex.reality_public_key:
        return
    conn = ServerConnection(ex.ip, ex.ssh_user, port=ex.ssh_port)
    problems = check_exit(conn, ex, cfg)
    st = _load_state()
    st["fails"] = st.get("fails", 0) + 1 if problems else 0
    now = int(time.time())
    if not problems:
        if datetime.now().minute < 10:  # раз в час отметка «жива»
            _log(f"в порядке: имена {[ex.vpn_sni] + list(ex.vpn_sni_legacy)}, адрес маскировки {ex.vpn_dest or ex.vpn_sni}")
        _save_state(st)
        return
    action = plan(problems)
    _log(f"проблемы {problems}, подряд {st['fails']}")
    if st["fails"] >= FAILS_BEFORE_HEAL:
        if action == "human":
            _log("нужен человек: Xray, конфиг и адрес маскировки в порядке, а имена не проходят")
        elif not cfg.selfcheck_heal:
            _log(f"сделала бы: {action} (selfcheck_heal выключен)")
        elif now - st.get("last_heal", 0) < HEAL_PAUSE_S:
            _log(f"починка {action} ждёт: прошлая была меньше часа назад")
        else:
            st["last_heal"] = now
            _heal(conn, ex, cfg, action)
            after = check_exit(conn, ex, cfg)
            _log(f"после починки {action}: " + (f"осталось {after}" if after else "всё в порядке"))
    _save_state(st)


def run_selfcheck(cfg) -> None:
    try:
        _run(cfg)
    except Exception as e:  # самопроверка не должна ронять монитор
        _log(f"сбой самопроверки: {type(e).__name__}: {e}")
