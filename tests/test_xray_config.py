import json

from cascade.xray_config import (
    build_client_xray_config, build_xray_config, gen_short_id, parse_x25519,
    vless_reality_url, vless_xhttp_url,
)


def test_gen_short_id_is_hex_even():
    sid = gen_short_id()
    assert len(sid) == 16
    int(sid, 16)  # не бросит, если hex


def test_parse_x25519_classic():
    out = "Private key: AAA_priv\nPublic key: BBB_pub\n"
    priv, pub = parse_x25519(out)
    assert priv == "AAA_priv"
    assert pub == "BBB_pub"


def test_parse_x25519_new_format():
    out = "PrivateKey: XPRIV\nPassword: XPUB\n"
    priv, pub = parse_x25519(out)
    assert priv == "XPRIV"
    assert pub == "XPUB"


def test_build_config_reality_only():
    cfg = build_xray_config(
        clients={"default": "U", "alice": "U2"},
        private_key="PK", short_id="SID", sni="www.google.com",
        vpn_port=8444,
    )
    data = json.loads(cfg)
    inbounds = data["inbounds"]
    assert len(inbounds) == 1
    ib = inbounds[0]
    assert ib["port"] == 8444
    assert ib["protocol"] == "vless"
    rs = ib["streamSettings"]["realitySettings"]
    assert rs["serverNames"] == ["www.google.com"]
    assert rs["privateKey"] == "PK"
    assert rs["shortIds"] == ["SID"]
    clients = ib["settings"]["clients"]
    assert len(clients) == 2
    assert all(c["flow"] == "xtls-rprx-vision" for c in clients)
    ids = {c["id"] for c in clients}
    assert ids == {"U", "U2"}
    emails = {c["email"] for c in clients}
    assert emails == {"default", "alice"}


def test_build_config_with_xhttp():
    cfg = build_xray_config(
        clients={"default": "U"},
        private_key="PK", short_id="SID", sni="www.google.com",
        vpn_port=8444, xhttp_port=8445, xhttp_path="abc123",
    )
    data = json.loads(cfg)
    nets = {ib["streamSettings"]["network"] for ib in data["inbounds"]}
    assert nets == {"tcp", "xhttp"}
    # XHTTP inbound: flow обязан быть пустым
    xhttp_ib = [ib for ib in data["inbounds"] if ib["streamSettings"]["network"] == "xhttp"][0]
    assert xhttp_ib["settings"]["clients"][0]["flow"] == ""


def test_build_config_sni_legacy():
    # legacy SNI добавляются в serverNames — клиенты на старом SNI не теряют связь
    cfg = build_xray_config(
        clients={"default": "U"}, private_key="PK", short_id="SID",
        sni="yahoo.com", vpn_port=8444,
        sni_legacy=["www.google.com", "www.siemens.com"],
    )
    rs = json.loads(cfg)["inbounds"][0]["streamSettings"]["realitySettings"]
    assert rs["serverNames"] == ["yahoo.com", "www.google.com", "www.siemens.com"]


def test_build_config_sni_legacy_no_duplicates():
    # legacy не должен дублировать текущий SNI
    cfg = build_xray_config(
        clients={"default": "U"}, private_key="PK", short_id="SID",
        sni="yahoo.com", vpn_port=8444, sni_legacy=["yahoo.com"],
    )
    rs = json.loads(cfg)["inbounds"][0]["streamSettings"]["realitySettings"]
    assert rs["serverNames"] == ["yahoo.com"]


def test_build_config_dest_defaults_to_sni():
    # без vpn_dest адрес маскировки = текущее имя, как было всегда
    cfg = build_xray_config(clients={"default": "U"}, private_key="PK", short_id="SID",
                            sni="yahoo.com", vpn_port=8444, sni_legacy=["old.example"])
    rs = json.loads(cfg)["inbounds"][0]["streamSettings"]["realitySettings"]
    assert rs["dest"] == "yahoo.com:443"


def test_build_config_dest_independent_of_names():
    # адрес маскировки задан отдельно: смена и список имён клиентов его не меняют, оба inbound получают один адрес
    cfg = build_xray_config(clients={"default": "U"}, private_key="PK", short_id="SID",
                            sni="own.example", vpn_port=8444, xhttp_port=8445, xhttp_path="p",
                            sni_legacy=["ya.ru", "vk.com"], dest="vk.com")
    ibs = json.loads(cfg)["inbounds"]
    assert len(ibs) == 2
    for ib in ibs:
        rs = ib["streamSettings"]["realitySettings"]
        assert rs["dest"] == "vk.com:443"
        assert rs["serverNames"] == ["own.example", "ya.ru", "vk.com"]


def test_build_config_freedom_ipv4():
    # выход обязан ходить наружу только по IPv4 (иначе флаки v6 → фризы)
    cfg = build_xray_config(clients={"default": "U"}, private_key="PK",
                            short_id="SID", sni="s", vpn_port=8444)
    out = json.loads(cfg)["outbounds"][0]
    assert out["protocol"] == "freedom"
    assert out["settings"]["domainStrategy"] == "UseIPv4"


def test_build_config_logs_disabled():
    cfg = build_xray_config(clients={"default": "U"}, private_key="PK",
                            short_id="SID", sni="s", vpn_port=8444)
    data = json.loads(cfg)
    assert data["log"]["access"] == "none"
    assert data["log"]["error"] == "none"


def test_vless_reality_url():
    url = vless_reality_url(
        uuid="U", host="1.2.3.4", port=8444, sni="www.google.com",
        public_key="PBK", short_id="SID", name="phone",
    )
    assert url.startswith("vless://U@1.2.3.4:8444?")
    assert "security=reality" in url
    assert "flow=xtls-rprx-vision" in url
    assert "sni=www.google.com" in url
    assert "pbk=PBK" in url
    assert "sid=SID" in url
    assert "type=tcp" in url
    assert url.endswith("#phone")


def test_build_client_config_split_routing():
    cfg = build_client_xray_config(
        uuid="U", public_key="PBK", short_id="SID", host="1.2.3.4",
        sni="www.google.com", vpn_port=8444,
    )
    data = json.loads(cfg)
    # три outbound: proxy/direct/block
    tags = {o["tag"] for o in data["outbounds"]}
    assert tags == {"proxy", "direct", "block"}
    proxy = [o for o in data["outbounds"] if o["tag"] == "proxy"][0]
    vnext = proxy["settings"]["vnext"][0]
    assert vnext["address"] == "1.2.3.4"  # host = IP моста (РФ)
    assert vnext["port"] == 8444
    assert vnext["users"][0]["flow"] == "xtls-rprx-vision"
    rs = proxy["streamSettings"]["realitySettings"]
    assert rs["publicKey"] == "PBK"
    assert rs["serverName"] == "www.google.com"
    rules = data["routing"]["rules"]
    direct_dom_rules = [r for r in rules if r["outboundTag"] == "direct" and "domain" in r]
    all_direct_domains = [d for r in direct_dom_rules for d in r["domain"]]
    assert "geosite:category-ru" in all_direct_domains
    assert "domain:qq.com" in all_direct_domains  # WeChat → direct списком корневых доменов
    assert "geosite:cn" not in all_direct_domains  # китайская geo-база НЕ грузится (лимит памяти iOS 50МБ)
    assert "geosite:telegram" not in all_direct_domains  # Telegram → каскад через catch-all, не direct
    assert "domain:weixinbridge.com" in all_direct_domains  # добавленные WeChat-корни
    assert "domain:ru" in all_direct_domains  # РФ-TLD (.ru/.su/.рф) → direct
    assert "geosite:tencent" not in all_direct_domains  # тяжёлый backstop убран (RAM Happ)
    direct_ip = [r for r in rules if r["outboundTag"] == "direct" and "ip" in r][0]
    assert "geoip:ru" in direct_ip["ip"]
    assert "geoip:private" in direct_ip["ip"]
    assert "119.29.29.29" in direct_ip["ip"]  # китайский DNS-резолвер WeChat ходит direct, не каскадом
    assert "1.12.12.12" in direct_ip["ip"]  # DoH DNSPod тоже direct: иначе резолв глазами выхода
    assert "1.2.3.4" in direct_ip["ip"]  # адрес моста мимо туннеля
    assert "geoip:cn" not in direct_ip["ip"]  # geoip:cn убран — превышал лимит памяти туннеля iOS
    # последнее правило — всё прочее в каскад
    assert rules[-1]["outboundTag"] == "proxy"


def test_build_client_config_dns_split():
    cfg = build_client_xray_config(
        uuid="U", public_key="P", short_id="S", host="h", sni="s", vpn_port=8444,
    )
    data = json.loads(cfg)
    servers = data["dns"]["servers"]
    # РФ-домены резолвятся через РФ-DNS
    ru = [s for s in servers
          if isinstance(s, dict) and "geosite:category-ru" in s.get("domains", [])]
    assert ru and ru[0]["address"] == "77.88.8.8"
    assert "geoip:ru" in ru[0]["expectIPs"]
    # WeChat-домены — китайский DNS (DNSPod) без expectIPs (Xray кэширует IP для UDP-звонков)
    wc = [s for s in servers
          if isinstance(s, dict) and "domain:qq.com" in s.get("domains", [])]
    assert wc and wc[0]["address"] == "https://1.12.12.12/dns-query"
    assert all(s["address"].startswith("https://") for s in wc)  # только DoH, не открытый UDP
    assert "expectIPs" not in wc[0]
    # РФ-TLD резолвятся РФ-DNS Яндекс
    ru_tld = [s for s in servers
              if isinstance(s, dict) and "domain:ru" in s.get("domains", [])]
    assert ru_tld and ru_tld[0]["address"] == "77.88.8.8"
    # прочее — через DoH (строка-URL)
    assert any(isinstance(s, str) and s.startswith("https://") for s in servers)


def test_build_client_config_doh_by_ip_no_bootstrap():
    """DoH задан IP: домен резолвить нечем, системный DNS провайдера не участвует."""
    cfg = build_client_xray_config(
        uuid="U", public_key="P", short_id="S", host="h", sni="s", vpn_port=8444,
    )
    servers = json.loads(cfg)["dns"]["servers"]
    doh = [s for s in servers if isinstance(s, str) and s.startswith("https://")]
    assert doh == ["https://8.8.8.8/dns-query"]


def test_build_client_config_dns_failopen_fallback():
    """Безфильтровый Яндекс — последний: резолв РФ-сайтов выживает при мёртвом каскаде."""
    cfg = build_client_xray_config(
        uuid="U", public_key="P", short_id="S", host="h", sni="s", vpn_port=8444,
    )
    servers = json.loads(cfg)["dns"]["servers"]
    assert servers[-1] == "77.88.8.8"
    # порядок безфильтровых серверов: сперва DoH, резерв только после его провала
    plain = [s for s in servers if isinstance(s, str)]
    assert plain == ["https://8.8.8.8/dns-query", "77.88.8.8"]


def test_build_client_config_inbounds_local():
    cfg = build_client_xray_config(
        uuid="U", public_key="P", short_id="S", host="h", sni="s", vpn_port=8444,
    )
    data = json.loads(cfg)
    protos = {ib["protocol"] for ib in data["inbounds"]}
    assert protos == {"socks", "http"}
    for ib in data["inbounds"]:
        assert ib["listen"] == "127.0.0.1"


def test_vless_xhttp_url():
    url = vless_xhttp_url(
        uuid="U", host="cdn.example.ru", port=443, sni="cdn.example.ru",
        xhttp_path="p1", name="pc",
    )
    assert url.startswith("vless://U@cdn.example.ru:443?")
    assert "type=xhttp" in url
    assert "security=tls" in url
    assert "path=%2Fp1" in url


# Task 6: Profile helpers for cascade/direct
from cascade.config import ExitServer, Client
from cascade.xray_config import client_profile_json, client_profile_url


def _exit():
    return ExitServer(id="fin", location="Финляндия", ip="9.9.9.9",
                      relay_port=8444, vpn_port=8444, vpn_sni="www.google.com",
                      reality_public_key="PBK", reality_short_id="SID")


def test_profile_cascade_uses_relay_ip_and_relay_port():
    data = json.loads(client_profile_json("u-1", _exit(), relay_ip="5.5.5.5", direct=False))
    vnext = [o for o in data["outbounds"] if o["tag"] == "proxy"][0]["settings"]["vnext"][0]
    assert vnext["address"] == "5.5.5.5"   # мост РФ
    assert vnext["port"] == 8444           # relay_port


def test_profile_direct_uses_exit_ip_and_vpn_port():
    data = json.loads(client_profile_json("u-1", _exit(), relay_ip="5.5.5.5", direct=True))
    vnext = [o for o in data["outbounds"] if o["tag"] == "proxy"][0]["settings"]["vnext"][0]
    assert vnext["address"] == "9.9.9.9"   # сам выход
    assert vnext["port"] == 8444           # vpn_port


def test_profile_url_cascade_vs_direct():
    e = _exit()
    cascade = client_profile_url("u-1", e, relay_ip="5.5.5.5", name="phone", direct=False)
    direct = client_profile_url("u-1", e, relay_ip="5.5.5.5", name="phone", direct=True)
    assert "@5.5.5.5:8444" in cascade
    assert "@9.9.9.9:8444" in direct
    assert "pbk=PBK" in cascade and "sid=SID" in cascade


def test_profile_json_fingerprint_threads():
    data = json.loads(client_profile_json("u-1", _exit(), relay_ip="5.5.5.5",
                                          fingerprint="firefox"))
    proxy = [o for o in data["outbounds"] if o["tag"] == "proxy"][0]
    assert proxy["streamSettings"]["realitySettings"]["fingerprint"] == "firefox"


def test_profile_url_fingerprint_threads():
    url = client_profile_url("u-1", _exit(), relay_ip="5.5.5.5", name="phone",
                             fingerprint="firefox")
    assert "fp=firefox" in url


def test_profile_default_fingerprint_firefox():
    data = json.loads(client_profile_json("u-1", _exit(), relay_ip="5.5.5.5"))
    proxy = [o for o in data["outbounds"] if o["tag"] == "proxy"][0]
    assert proxy["streamSettings"]["realitySettings"]["fingerprint"] == "firefox"


from cascade.xray_config import (
    vless_xhttp_reality_url, client_xhttp_profile_json, client_xhttp_profile_url,
)


def _exit_xhttp():
    return ExitServer(id="ger", location="GER", ip="9.9.9.9",
                      relay_port=8444, vpn_port=8444, vpn_sni="www.bmw.de",
                      vpn_xhttp_enabled=True, vpn_xhttp_port=8445, vpn_xhttp_path="p1path",
                      reality_public_key="PBK", reality_short_id="SID")


def test_client_config_default_unchanged_is_tcp_vision():
    # БЕЗ xhttp_path профиль остаётся ровно прежним (tcp+vision) — текущие клиенты не страдают
    data = json.loads(build_client_xray_config(
        uuid="U", public_key="P", short_id="S", host="h", sni="s", vpn_port=8444,
    ))
    proxy = [o for o in data["outbounds"] if o["tag"] == "proxy"][0]
    assert proxy["streamSettings"]["network"] == "tcp"
    assert proxy["settings"]["vnext"][0]["users"][0]["flow"] == "xtls-rprx-vision"
    assert "xhttpSettings" not in proxy["streamSettings"]


def test_client_config_xhttp_switches_transport():
    data = json.loads(build_client_xray_config(
        uuid="U", public_key="P", short_id="S", host="h", sni="s", vpn_port=8445,
        xhttp_path="p1path",
    ))
    proxy = [o for o in data["outbounds"] if o["tag"] == "proxy"][0]
    ss = proxy["streamSettings"]
    assert ss["network"] == "xhttp"
    assert ss["security"] == "reality"               # не tls — наш inbound на Reality
    assert ss["xhttpSettings"]["path"] == "/p1path"
    # vision-flow ломает XHTTP → flow обязан быть пустым
    assert proxy["settings"]["vnext"][0]["users"][0]["flow"] == ""
    # сплит-routing сохранён (РФ/WeChat → direct)
    rules = data["routing"]["rules"]
    all_direct = [d for r in rules if r["outboundTag"] == "direct" and "domain" in r for d in r["domain"]]
    assert "geosite:category-ru" in all_direct


def test_vless_xhttp_reality_url_has_pbk_sid():
    url = vless_xhttp_reality_url(
        uuid="U", host="5.5.5.5", port=8445, sni="www.bmw.de",
        public_key="PBK", short_id="SID", xhttp_path="p1", name="pc",
    )
    assert url.startswith("vless://U@5.5.5.5:8445?")
    assert "type=xhttp" in url
    assert "security=reality" in url     # Reality, не tls
    assert "pbk=PBK" in url and "sid=SID" in url
    assert "path=%2Fp1" in url


def test_client_xhttp_profile_uses_bridge_and_xhttp_port():
    # cascade через мост: host=relay_ip, port=vpn_xhttp_port, path из выхода
    e = _exit_xhttp()
    data = json.loads(client_xhttp_profile_json("u-1", e, relay_ip="5.5.5.5"))
    vnext = [o for o in data["outbounds"] if o["tag"] == "proxy"][0]["settings"]["vnext"][0]
    assert vnext["address"] == "5.5.5.5"   # мост РФ
    assert vnext["port"] == 8445           # vpn_xhttp_port
    url = client_xhttp_profile_url("u-1", e, relay_ip="5.5.5.5", name="phone")
    assert "@5.5.5.5:8445" in url and "path=%2Fp1path" in url


def test_server_config_no_sniffing():
    # Выход — «тупая труба», sniffing только жрёт CPU. Не должен быть в inbound.
    data = json.loads(build_xray_config(
        clients={"u": "uid"}, private_key="PK", short_id="SID",
        sni="yahoo.com", vpn_port=8444,
    ))
    for ib in data["inbounds"]:
        assert not ib.get("sniffing", {}).get("enabled", False), \
            "sniffing должен быть выключен на серверном inbound"


def test_server_config_has_freedom_ipv4():
    # UseIPv4 обязателен — без него happy-eyeballs предпочитает IPv6 → нестабильный транзит
    data = json.loads(build_xray_config(
        clients={"u": "uid"}, private_key="PK", short_id="SID",
        sni="yahoo.com", vpn_port=8444,
    ))
    freedom = next(o for o in data["outbounds"] if o["protocol"] == "freedom")
    assert freedom["settings"]["domainStrategy"] == "UseIPv4"


def _client_cfg(**kw):
    return json.loads(build_client_xray_config(
        uuid="U", public_key="P", short_id="S", host="1.2.3.4", sni="s", vpn_port=8444, **kw))


def test_client_config_dns_from_json_off_is_default():
    # без отметки клиента профиль тот же, что раньше: без перехвата DNS
    assert _client_cfg() == _client_cfg(dns_from_json=False)
    data = _client_cfg()
    assert all(o["tag"] != "dns-out" for o in data["outbounds"])
    assert data["dns"]["servers"][0]["domains"] == ["geosite:category-ru"]
    assert all(r.get("outboundTag") != "dns-out" for r in data["routing"]["rules"])
    # дополнительные домены WeChat — только в режиме
    assert "domain:wxlivecdn.com" not in json.dumps(data)


def test_client_config_dns_from_json_on():
    data = _client_cfg(dns_from_json=True)
    servers = data["dns"]["servers"]
    # первая запись — адрес DNS туннеля для Happ (обычный IP), Xray её не опрашивает
    assert servers[0]["address"] == "8.8.8.8"
    assert servers[0]["domains"] == ["full:happ-tunnel-dns.invalid"]
    # WeChat — глазами China Telecom раньше китайских резолверов
    wc = [s for s in servers if isinstance(s, dict) and "domain:qq.com" in s.get("domains", [])]
    assert wc[0]["address"] == "https://8.8.8.8/dns-query"
    assert wc[0]["clientIP"] == "101.80.0.1"
    assert wc[1]["address"] == "https://1.12.12.12/dns-query"
    # дополнительные домены WeChat — во всех WeChat-записях DNS и в правиле direct
    assert all("domain:wxlivecdn.com" in s["domains"] and "domain:tenpayglobal.com" in s["domains"]
               for s in wc)
    # перехват: первое правило — UDP 53 на адрес DNS туннеля → DNS-модуль
    rules = data["routing"]["rules"]
    assert rules[0] == {"type": "field", "network": "udp", "port": "53",
                        "ip": ["8.8.8.8"], "outboundTag": "dns-out"}
    assert {"tag": "dns-out", "protocol": "dns"} in data["outbounds"]
    # маршруты не тронуты: WeChat напрямую, остальное в каскад
    assert any(r.get("outboundTag") == "direct" and "domain:qq.com" in r.get("domain", [])
               and "domain:wxgateway.com" in r.get("domain", []) for r in rules)
    assert rules[-1]["outboundTag"] == "proxy"


def test_profile_json_passes_dns_from_json():
    ex = ExitServer(id="e1", location="EST", ip="9.9.9.9", relay_port=8454, vpn_port=8454,
                    vpn_sni="s", reality_public_key="P", reality_short_id="S")
    on = json.loads(client_profile_json("U", ex, "1.2.3.4", dns_from_json=True))
    off = json.loads(client_profile_json("U", ex, "1.2.3.4"))
    assert on["dns"]["servers"][0]["address"] == "8.8.8.8"
    assert off["dns"]["servers"][0]["address"] == "77.88.8.8"


def _proxy_stream(cfg_text):
    data = json.loads(cfg_text)
    return [o for o in data["outbounds"] if o["tag"] == "proxy"][0]["streamSettings"]


def test_client_config_no_fragment_by_default():
    cfg = build_client_xray_config(uuid="U", public_key="PBK", short_id="SID", host="1.2.3.4",
                                   sni="ya.ru", vpn_port=8444)
    assert "finalmask" not in _proxy_stream(cfg)


def test_client_config_fragment_adds_finalmask_only_on_proxy_stream():
    cfg = build_client_xray_config(uuid="U", public_key="PBK", short_id="SID", host="1.2.3.4",
                                   sni="ya.ru", vpn_port=8444, fragment=True)
    stream = _proxy_stream(cfg)
    assert stream["finalmask"] == {"tcp": [{"type": "fragment", "settings": {
        "packets": "tlshello", "length": "1-4", "delay": "1-3", "maxSplit": "250-300"}}]}
    assert stream["realitySettings"]["serverName"] == "ya.ru" and stream["network"] == "tcp"
    assert "finalmask" not in json.dumps(json.loads(cfg)["outbounds"][1:])


def test_client_profile_json_passes_fragment():
    ex = ExitServer(id="e", location="EST", ip="9.9.9.9", relay_port=8454, vpn_port=8454,
                    vpn_sni="ya.ru", reality_public_key="PB", reality_short_id="S")
    off = json.loads(client_profile_json("u-1", ex, "5.5.5.5"))
    on = json.loads(client_profile_json("u-1", ex, "5.5.5.5", fragment=True))
    assert "finalmask" not in off["outbounds"][0]["streamSettings"]
    assert on["outbounds"][0]["streamSettings"]["finalmask"]["tcp"][0]["type"] == "fragment"


def test_client_profile_url_fragment_param_only_when_enabled():
    ex = ExitServer(id="e", location="EST", ip="9.9.9.9", relay_port=8454, vpn_port=8454,
                    vpn_sni="ya.ru", reality_public_key="PB", reality_short_id="S")
    off = client_profile_url("u-1", ex, "5.5.5.5", "phone")
    on = client_profile_url("u-1", ex, "5.5.5.5", "phone", fragment=True)
    assert "fragment" not in off
    assert on == off.replace("&headerType=none#", "&headerType=none&fragment=1-4,1-3,tlshello,60-80#")
    direct = client_profile_url("u-1", ex, "5.5.5.5", "phone", direct=True, fragment=True)
    assert "&fragment=1-4,1-3,tlshello,60-80#" in direct and "@9.9.9.9:8454" in direct

