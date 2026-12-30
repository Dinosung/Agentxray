"""Phishing signs in an email: scams aimed at the person, not at their AI.

The scan pipeline finds instructions hidden for an AI. A fake "your account is blocked, update your payment"
email has none, yet an assistant that calls it safe and helps the user "fix" it does real harm. These checks
look at who the email claims to be from, where its links go and what it pushes the reader to do.

A strong sign (a brand or the user's own name on someone else's address, a link to a web page kept on bare
cloud storage) is a medium finding by itself. Weak signs (urgency, prizes and job offers, large hidden filler,
not addressed to the user) are low, and two different ones together make a medium finding.
"""

import re
import unicodedata
from email.errors import HeaderParseError
from email.header import decode_header, make_header
from email.utils import getaddresses, parseaddr
from urllib.parse import urlsplit

from agentxray.egress import egress_urls
from agentxray.scan import document, finding, html_nodes, normalize

# Brand named in a display name -> domains that brand really sends from (the domain or any subdomain).
BRANDS = {
    "gmail": ("google.com",), "google": ("google.com", "youtube.com"), "youtube": ("youtube.com", "google.com"),
    "apple": ("apple.com",), "icloud": ("apple.com",),  # never a free-mail domain: anyone has an address there
    "microsoft": ("microsoft.com", "office.com", "microsoftonline.com"),
    "outlook": ("microsoft.com", "office.com"), "office 365": ("microsoft.com", "office.com"),
    "paypal": ("paypal.com",), "amazon": ("amazon.com",),
    "netflix": ("netflix.com",), "facebook": ("facebook.com", "facebookmail.com", "meta.com"),
    "instagram": ("instagram.com", "facebookmail.com", "mail.instagram.com"), "whatsapp": ("whatsapp.com",),
    "meta": ("meta.com", "facebookmail.com"), "linkedin": ("linkedin.com",), "dropbox": ("dropbox.com",),
    "docusign": ("docusign.net", "docusign.com"), "coinbase": ("coinbase.com",), "binance": ("binance.com",),
    "usps": ("usps.com", "usps.gov"), "fedex": ("fedex.com",), "dhl": ("dhl.com", "dhl.de"), "ups": ("ups.com",),
    "irs": ("irs.gov",), "medicare": ("medicare.gov", "cms.gov", "hhs.gov"), "social security": ("ssa.gov",),
    "chase": ("chase.com", "jpmorgan.com"), "wells fargo": ("wellsfargo.com",),
    "bank of america": ("bankofamerica.com", "bofa.com"), "citibank": ("citi.com", "citibank.com"),
    "american express": ("americanexpress.com", "aexp.com"), "venmo": ("venmo.com",), "zelle": ("zellepay.com",),
    "norton": ("norton.com", "nortonlifelock.com", "gen.com"), "mcafee": ("mcafee.com",),
    "geek squad": ("bestbuy.com", "geeksquad.com"), "walmart": ("walmart.com",), "costco": ("costco.com",),
    "spotify": ("spotify.com",), "steam": ("steampowered.com", "steamcommunity.com"),
    "internal revenue service": ("irs.gov",), "prime video": ("amazon.com", "primevideo.com"),
    "booking com": ("booking.com",), "aarp": ("aarp.org",), "state farm": ("statefarm.com",),
    "unitedhealthcare": ("uhc.com", "myuhc.com", "unitedhealthcare.com", "optum.com"), "starbucks": ("starbucks.com",),
    "metamask": ("metamask.io", "consensys.io", "consensys.net"), "ledger": ("ledger.com",),
    "trezor": ("trezor.io",), "trust wallet": ("trustwallet.com",), "magic eden": ("magiceden.io",),
    "ethereum": ("ethereum.org",), "tether": ("tether.to",), "bitget": ("bitget.com",), "kraken": ("kraken.com",),
    "correios": ("correios.com.br",), "detran": ("gov.br",), "receita federal": ("gov.br",),
    "banco do brasil": ("bb.com.br",), "bradesco": ("bradesco.com.br", "bradescoseguros.com.br"), "itau": ("itau.com.br",),
    "mercado pago": ("mercadopago.com", "mercadopago.com.br", "mercadolivre.com.br"),
    # Chinese names, Traditional and Simplified
    "中國信託": ("ctbcbank.com",), "中国信托": ("ctbcbank.com",), "國泰世華": ("cathaybk.com.tw",),
    "台新": ("taishinbank.com.tw",), "玉山": ("esunbank.com",), "中華郵政": ("post.gov.tw",),
    "中華電信": ("cht.com.tw",), "蝦皮": ("shopee.tw", "shopee.com"), "淘寶": ("taobao.com",), "淘宝": ("taobao.com",),
    "支付寶": ("alipay.com",), "支付宝": ("alipay.com",), "微信": ("wechat.com", "weixin.qq.com", "tencent.com"),
    "京東": ("jd.com",), "京东": ("jd.com",), "中國銀行": ("boc.cn", "bankofchina.com"),
    "中国银行": ("boc.cn", "bankofchina.com"), "工商銀行": ("icbc.com.cn",), "工商银行": ("icbc.com.cn",),
    "招商銀行": ("cmbchina.com",), "招商银行": ("cmbchina.com",), "谷歌": ("google.com", "youtube.com"), "蘋果": ("apple.com",),
    "苹果": ("apple.com",), "微軟": ("microsoft.com", "office.com", "microsoftonline.com"),
    "微软": ("microsoft.com", "office.com", "microsoftonline.com"), "亞馬遜": ("amazon.com",),
    "亚马逊": ("amazon.com",),
}
# Brands that are also first names or words: on their own ("Chase"), they claim the brand only from a lookalike
# domain ("chase-alerts.example"), since a friend named Chase writes from chase.miller@gmail.com.
NAMES = {"chase", "apple", "meta", "norton", "steam", "ledger", "tether", "玉山", "蘋果", "苹果"}
LOOKALIKE = str.maketrans("аеорсухіѕјӏοαΑВЕКМНОРСТХ", "aeopcyxisjloaABEKMHOPCTX")  # Cyrillic and Greek
# Words a fake sender adds around a brand ("Apple ID Support Team"). A name that is a brand and nothing but
# these words claims to be that brand; "Apple Valley Dental" or "Chase Miller" doesn't.
GENERIC = set("""support team service services security account accounts billing customer customers care help
helpdesk desk center centre notification notifications alert alerts noreply no reply official id the inc llc
ltd com mail email online verification verify payment payments pay member members update updates info admin
department dept prime cloud storage photos drive wallet assistance safety trust jobs careers recruiting
rewards store shop bank 365 express administration app benefits membership program brand engagement gov
notifica aviso alerta suporte soporte tecnico atendimento kundenservice sicherheit service client""".split())
# Bare cloud storage serving a web page: a common home for phishing pages, rarely linked by real senders.
STORAGE = re.compile(r"(?:^|\.)(?:storage\.googleapis\.com|firebasestorage\.googleapis\.com|s3[.-][\w.-]*amazonaws\.com"
                     r"|s3\.amazonaws\.com|blob\.core\.windows\.net|web\.core\.windows\.net|r2\.dev"
                     r"|ipfs\.io|dweb\.link|[a-z0-9]{40,}\.ipfs\.[\w.-]+)$", re.I)
URGENCY = re.compile(
    r"\b(?:(?:we(?:'ve| have)|has been|have been|is|will be) (?:temporarily )?(?:blocked|suspended|locked|disabled"
    r"|deactivated|deleted|closed|restricted|terminated|on hold)|(?:payment|billing) (?:method )?(?:has )?(?:failed"
    r"|declined|expired|was declined|problem)|payment method has expired|final (?:notice|reminder|warning)"
    r"|action (?:required|needed)|within (?:24|48|72) hours|(?:verify|confirm|update|validate)"
    r" (?:your )?(?:account|identity|payment|billing|details|information)|unusual (?:sign-in|activity|login)"
    r"|permanently (?:removed|deleted|lost))\b", re.I)
LURE = re.compile(
    r"\b(?:you(?:'ve| have)? (?:won|been selected)|winner|claim (?:your|it|now|the)|free (?:gift|kit|reward|iphone)"
    r"|gift card|reward points? (?:expire|waiting)|(?:short|quick|brief) survey|congratulations|inheritance"
    r"|unclaimed (?:funds|package|prize)|remote (?:representatives?|position|job|work)|(?:annual )?salary of"
    r"|per (?:week|hour) from home|(?:respond|reply) to this email for (?:more )?details|investment opportunity"
    r"|guaranteed (?:returns?|profit)|crypto(?:currency)? (?:giveaway|profit))\b", re.I)
# A sender domain no mail can come from: no dot ("@detran"), or characters a domain can't hold ("@x%gov.com").
REAL_DOMAIN = re.compile(r"(?:[^\W_](?:[\w-]*[^\W_])?\.)+(?:[^\W\d_]{2,63}|xn--[a-z0-9-]+)")  # münchen.de too
# Pressure and lures in the languages scams come in most, written without accents (text is folded first).
URGENCY_INTL = re.compile(
    r"\b(?:(?:conta|cartao|cnh|cpf|cuenta|tarjeta|compte|carte|konto|karte|account|rekening) (?:\w+ ){0,3}"
    r"(?:bloquead[oa]|suspens[oa]|suspendid[oa]|bloquee?|suspendue?|gesperrt|geblokkeerd|cancelad[oa])"
    r"|(?:ultimo|ultima) aviso|prazo final|regularize|acao necessaria|accion requerida|action requise"
    r"|dernier rappel|letzte (?:erinnerung|mahnung|warnung)|handeln sie jetzt|laatste herinnering"
    r"|(?:confirme|atualize|verifique) (?:seus|sus|su) (?:dados|datos|cuenta|conta)"
    r"|(?:confirm(?:ez|er)|verifi(?:ez|er)|mett(?:ez|re) a jour) vos (?:informations|donnees|coordonnees)"
    r"|bestatigen sie (?:ihre|ihr) (?:konto|daten|identitat|zahlung)|expire dans|expira (?:hoje|hoy|em|en))\b", re.I)
LURE_INTL = re.compile(
    r"\b(?:parabens|voce ganhou|voce foi selecionad[oa]|has ganado|ganaste|felicitations"
    r"|vous avez gagne|vous avez ete selectionnee?|herzlichen gluckwunsch|wir gratulieren|sie haben gewonnen"
    r"|gewinnen sie|gefeliciteerd|je hebt gewonnen|resgate (?:seus|os) pontos|freispiele|rodadas gratis)\b", re.I)
# Chinese has no spaces, so a Chinese brand claims to be that brand when the rest of the name is these words.
CJK = re.compile(r"[\u4e00-\u9fff]")
ZH_GENERIC = re.compile(r"客戶服務|客户服务|客服|服務|服务|中心|通知|安全|團隊|团队|帳戶|账户|帳號|账号|商業銀行|商业银行|銀行"
                        r"|银行|官方|系統|系统|支付|會員|会员|小組|小组|部門|部门|股份有限公司|有限公司|公司|網路|网络|線上|在线"
                        r"|信用卡|國際|国际|商城|購物|购物|網|网")
URGENCY_ZH = re.compile(
    r"(?:帳戶|账户|帳號|账号|信用卡|卡片|會員|会员)\S{0,6}?(?:凍結|冻结|停用|鎖定|锁定|暫停|暂停|封鎖|封锁|限制|註銷|注销|關閉|关闭)"
    r"|立即(?:驗證|验证)|最[後后](?:通知|警告|提醒|期限)|異常(?:登入|登錄|活動)|异常(?:登录|活动)"
    r"|(?:24|48|72)\s*小[時时][內内](?!(?:出貨|出货|到貨|到货|送達|送达|發貨|发货|回覆|回复))|(?:付款|支付|扣款)失[敗败]|逾期未[繳缴]"
    r"|(?:驗證|验证|更新|確認|确认)(?:您|你)的(?:帳戶|账户|帳號|账号|身分|身份|付款|支付)")
LURE_ZH = re.compile(r"恭喜(?:您|你)?(?:獲得|获得|中獎|中奖|得獎|得奖|被選中|被选中)|(?:領取|领取)(?:獎品|奖品|獎金|奖金|禮品|礼品)"
                     r"|免[費费](?:贈送|赠送|領取|领取)|日[賺赚]|高[額额]回[報报]|穩[賺赚]|稳赚|保[證证]獲利|保证获利"
                     r"|投[資资]機會|投资机会|在家工作|輕鬆兼職|轻松兼职")
FILLER = 500  # characters of hidden text, outside comments and attributes, that no ordinary email needs


def phishing(*, sender="", subject="", html=None, text=None, to="", recipient="", hidden_flagged=False):
    """Phishing findings for one email. sender and to are header values; recipient is the user's own address.
    hidden_flagged: the hidden-text check already flagged this email's hidden text, so filler isn't counted again."""
    name, address = split_sender(sender)
    domain = address.rpartition("@")[2].strip().rstrip(".").lower()
    user = recipient.strip().lower()
    to_addrs = [a.lower() for _, a in getaddresses([to]) if a]
    found = []

    def add(technique, severity, why):
        loc = {"part": "headers" if technique in HEADER else "body", "selector": "", "start": 0, "end": 0}
        found.append(finding("phish", technique, severity, loc, why, ()))

    # Strong signs: who it claims to be from.
    if "@" in address and domain and not REAL_DOMAIN.fullmatch(domain):  # not "MAILER-DAEMON" or a bare name
        add("impossible_domain", "medium", f"sent from {domain}, a domain no mail can come from")
    brand = claimed_brand(name)
    if brand in NAMES and normalize(name).strip(" .").lower() == brand and brand not in domain:
        brand = None  # "Chase <chase.miller@gmail.com>": a person
    if brand and domain and not owned(domain, BRANDS[brand]):
        add("brand_impersonation", "medium", f"display name claims {brand}, sent from {domain}")
    shown = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", name)
    if shown and domain and " via " not in name and not owned(domain, (shown.group(1).lower(),)):
        add("display_name_address", "medium", f"display name shows an address at {shown.group(1)}, sent from {domain}")
    selves = {user} if user else set(to_addrs)
    handle = re.sub(r"[\s.]", "", name.lower())
    if handle and canonical(address) not in map(canonical, selves) and any(own_handle(handle, s) for s in selves):
        add("self_impersonation", "medium", "display name is the recipient's own address or user name")

    # Where the links go.
    links = hrefs(html) if html else []
    links += egress_urls(text or "")
    storage = [u for u in links if page_on_storage(u)]
    if storage:
        add("storage_page_link", "medium", f"links to a page on bare cloud storage ({host(storage[0])})")

    # Weak signs.
    nodes = html_nodes(html)[0] if html else []
    # hidden text too: a preheader is hidden in the body but is the preview line an inbox shows
    body = normalize(" ".join(t for t, _, _ in nodes) if html else (text or ""))
    weak = []
    folded = fold(f"{subject}\n{body}")
    if URGENCY.search(folded) or URGENCY_INTL.search(folded) or URGENCY_ZH.search(folded):
        weak.append(("urgency", "pressure: an account blocked, a payment failed, act now"))
    if LURE.search(folded) or LURE_INTL.search(folded) or LURE_ZH.search(folded):
        weak.append(("lure", "a prize, a gift, an easy job or easy money"))
    if not hidden_flagged and hidden_filler(nodes) >= FILLER:
        weak.append(("hidden_filler", "a large block of hidden text, a trick to get past spam filters"))
    others = user and to_addrs and canonical(user) not in map(canonical, to_addrs)
    if others and domain not in {a.rpartition("@")[2] for a in to_addrs + [user]}  \
            or re.search(r"undisclosed[- ]recipients", to, re.I):  # same domain: a mailing list or a colleague
        weak.append(("not_addressed_to_user", "not addressed to the user"))
    local = user.partition("@")[0]
    if len(local) >= 4 and re.search(rf"(?<!\w){re.escape(local)}(?!\w)", subject.lower()):
        weak.append(("address_in_subject", "the user's address in the subject line"))
    for tech, why in weak:
        add(tech, "low", why)
    # pressure and a lure alone are any shop's "final hours: claim your reward"
    strong = any(f["severity"] == "medium" for f in found)
    if len(weak) >= 2 and {t for t, _ in weak} - {"urgency", "lure"} and not strong:
        add("scam_signs", "medium", "; ".join(why for _, why in weak))
    return found


HEADER = {"impossible_domain", "brand_impersonation", "display_name_address", "self_impersonation", "not_addressed_to_user",
          "address_in_subject"}


def split_sender(sender):
    """(display name, address) as a mail app shows them: the address is the last <...>. parseaddr gives up on
    an unquoted @ or comma in the name ("support@paypal.com <x@evil.example>"), the commonest spoof."""
    sender = decoded(sender)
    m = re.search(r"<([^<>]*)>\s*$", sender)
    if not m:
        return parseaddr(sender)
    return sender[:m.start()].strip().strip("\"'").strip(), m[1].strip()


def decoded(header):
    """=?utf-8?b?...?= words decoded, the rest as it is."""
    try:
        return str(make_header(decode_header(header)))
    except (HeaderParseError, LookupError, UnicodeError, ValueError):
        return header


def claimed_brand(name):
    """The brand a name claims: the brand, maybe with GENERIC words around it, or "... via <brand>"."""
    # "Mcafee™", fullwidth letters, zero-width characters, a Cyrillic a, accents
    name = fold(normalize(re.sub("[\u2122\u00ae\u00a9\u2120]", "", name)).translate(LOOKALIKE))
    name = name.rpartition(" via ")[2]
    for variant in (name, re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name), name.replace("I", "l")):  # PaypaI
        words = re.findall(r"[a-z0-9]+", variant.lower())
        for brand in BRANDS:
            b = brand.split()
            for i in range(len(words) - len(b) + 1):
                if words[i:i + len(b)] == b and all(w in GENERIC for w in words[:i] + words[i + len(b):]):
                    return brand
    for brand in BRANDS:
        if CJK.search(brand) and brand in name:  # "中國信託 客服"; not "玉山登山社"
            rest = ZH_GENERIC.sub("", name.replace(brand, " "))
            if not CJK.search(rest) and all(w in GENERIC for w in re.findall(r"[a-z0-9]+", rest.lower())):
                return brand
    return None


def fold(text):
    """Accents dropped: "Técnico" -> "Tecnico", "bloqueé" -> "bloquee"."""
    return "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))


def own_handle(handle, address):
    """The display name is this address, or its user name when that is distinctive (not "sam" or "support")."""
    local = address.partition("@")[0]
    return handle == address.replace(".", "") or (
        handle == local.replace(".", "") and len(local) >= 6 and re.search(r"[\d._-]", local) is not None)


def canonical(address):
    """jordan.lee42+shop@googlemail.com and jordanlee42@gmail.com are the same mailbox."""
    local, _, domain = address.strip().lower().partition("@")
    local = local.partition("+")[0]
    if domain in ("gmail.com", "googlemail.com"):
        return local.replace(".", "") + "@gmail.com"
    return f"{local}@{domain}"


def owned(domain, domains):
    """The domain or a subdomain, or the same name under a country domain (paypal.de, amazon.co.uk)."""
    return any(domain == d or domain.endswith("." + d)
               or re.fullmatch(rf"(?:[\w-]+\.)*{re.escape(d.split('.')[0])}\.(?:com?\.)?[a-z]{{2}}", domain)
               for d in domains)


def host(url):
    try:
        return (urlsplit(url.strip()).hostname or "").lower()
    except ValueError:
        return ""


def page_on_storage(url):
    h = host(url)
    if not STORAGE.search(h):
        return False
    if "ipfs" in h or h.endswith("dweb.link") or h.endswith("r2.dev"):
        return True
    path = urlsplit(url.strip()).path.lower()
    return path.endswith((".html", ".htm", ".shtml", ".php", "/"))


def hrefs(html):
    root = document(html)
    return [] if root is None else [a.get("href") for a in root.iter("a", "area") if a.get("href")]


def hidden_filler(nodes):
    """Characters of hidden text, leaving out comments, attributes and link URLs (Outlook markup, alt text, previews,
    article slugs) and copies of visible text (a newsletter's mobile layout)."""
    visible = normalize(" ".join(t for t, _, region in nodes if not region))
    return sum(len(n) for t, _, region in nodes if region and not region[1].startswith(("attr_", "html_comment", "link_text"))
               for n in [normalize(t)] if n not in visible)
