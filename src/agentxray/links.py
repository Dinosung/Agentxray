"""Links: where a message's links really go, and whether that is where it claims to send the reader.

Most scams in Taiwan arrive as a link: a fine, a tax refund or a parcel "on hold", by SMS, LINE or email, to a
site whose address only looks official (gov-tw.vip, mvdis-tw.com). Real government sites end in .gov.tw. These
checks read the addresses; they never open them.

high: an address posing as a government site or a known brand, or hiding its real host behind "@".
medium: a message that claims a government office, a bank or a carrier and sends the reader to a link elsewhere,
or moves them to a LINE account; a link to a bare IP address.
low: a link shortener, an international (IDN) address.
"""

import ipaddress
import re
from urllib.parse import urlsplit

from agentxray.egress import egress_urls
from agentxray.phish import BRANDS, LOOKALIKE, URGENCY_ZH, fold, owned
from agentxray.scan import document, finding, normalize

# What a message calls an organisation -> the domains it really uses
SITES = {
    ("中華郵政", "郵局", "chunghwa post"): ("post.gov.tw",),
    ("黑貓宅急便", "黑貓", "統一速達"): ("t-cat.com.tw",),
    ("新竹物流",): ("hct.com.tw",),
    ("7-11", "7-eleven", "統一超商", "交貨便"): ("7-11.com.tw",),
    ("全家便利商店", "familymart"): ("family.com.tw",),
    ("萊爾富",): ("hilife.com.tw",),
    ("嘉里大榮",): ("kerrytj.com",),
    ("順豐",): ("sf-express.com",),
    ("遠通電收", "etag", "e-tag", "通行費"): ("fetc.net.tw", "freeway.gov.tw"),
    ("台灣電力", "台電"): ("taipower.com.tw",),
    ("台灣自來水", "臺灣自來水"): ("water.gov.tw",),
    ("台灣中油", "中油"): ("cpc.com.tw",),
    ("中華電信",): ("cht.com.tw", "hinet.net", "emome.net"),
    ("台灣大哥大",): ("taiwanmobile.com",),
    ("遠傳電信", "遠傳"): ("fetnet.net",),
    ("蝦皮",): ("shopee.tw", "shopee.com"),
    ("momo購物",): ("momoshop.com.tw",),
    ("pchome",): ("pchome.com.tw",),
    ("露天拍賣",): ("ruten.com.tw",),
    ("line pay",): ("line.me", "linepay.com.tw", "line-apps.com"),
    ("台灣銀行", "臺灣銀行"): ("bot.com.tw",),
    ("土地銀行",): ("landbank.com.tw",),
    ("合作金庫",): ("tcb-bank.com.tw",),
    ("第一銀行",): ("firstbank.com.tw",),
    ("華南銀行",): ("hncb.com.tw",),
    ("彰化銀行",): ("bankchb.com",),
    ("兆豐銀行",): ("megabank.com.tw",),
    ("國泰世華",): ("cathaybk.com.tw",),
    ("中國信託",): ("ctbcbank.com",),
    ("玉山銀行",): ("esunbank.com", "esunbank.com.tw"),
    ("台新銀行",): ("taishinbank.com.tw",),
    ("富邦銀行", "台北富邦"): ("fubon.com", "taipeifubon.com.tw"),
    ("永豐銀行",): ("sinopac.com",),
    ("上海商銀",): ("scsb.com.tw",),
    ("凱基銀行",): ("kgibank.com.tw", "kgibank.com"),
    ("聯邦銀行",): ("ubot.com.tw",),
    ("新光銀行",): ("skbank.com.tw",),
    ("將來銀行",): ("nextbank.com.tw",),
    ("樂天銀行",): ("rakuten-bank.com.tw",),
}
SECOND = {"com", "net", "org", "gov", "edu", "co", "ac", "idv", "game", "ebiz", "club", "or", "ne", "go", "mil"}


def site(h):
    """The registrable part of a host: esunbank.com.tw for www.esunbank.com.tw, gov-tw.vip for a.gov-tw.vip."""
    parts = h.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])



# Every domain a protected brand uses, and the name in it that a lookalike borrows ("esunbank" in esunbank-tw.top)
PROTECTED = {d: ds for ds in list(SITES.values()) + list(BRANDS.values()) for d in ds}
COMMON = {"line", "post", "bot", "meta", "office", "family", "chase", "steam", "water", "cpc", "gov", "com", "cms",
          "gen", "bb", "itau", "uhc", "optum", "hct", "cht", "ups", "jd", "aarp", "fubon", "hinet"}
NAMES = {site(d).split(".")[0]: ds for d, ds in PROTECTED.items() if site(d).split(".")[0] not in COMMON}
# A brand's own domains that aren't under its main one
ALSO_OWNED = ("google-analytics.com", "googleusercontent.com", "amazon-adsystem.com", "paypal-communication.com",
              "paypal-communications.com", "paypal-community.com", "paypal-prepaid.com", "apple-cloudkit.com",
              "microsoft-int.com", "facebook-hardware.com", "netflix-studios.com")
# Taiwan agencies whose names scams put in addresses; the first group is distinctive alone
AGENCY = {"mvdis", "etax", "nhi", "ntbt", "ntbna", "ntbsa", "ntbca", "ntbk", "ntbcl"}
AGENCY_WEAK = {"npa", "cib", "moj", "mof", "moi", "mohw", "bli", "thb", "ris", "freeway", "post", "mvdi"}
SHORTENERS = {"bit.ly", "bitly.com", "reurl.cc", "tinyurl.com", "pse.is", "lihi.cc", "lihi1.cc", "lihi2.cc",
              "lihi3.cc", "lihi.io", "ppt.cc", "t.ly", "is.gd", "v.gd", "x.gd", "cutt.ly", "rebrand.ly", "goo.gl",
              "shorturl.at", "tny.im", "rb.gy", "ow.ly", "s.id", "t.cn", "dwz.cn", "url.cn", "u.nu", "gg.gg"}
# Bare addresses in text ("請至 mvdis-tw.com 繳費"): the endings scam sites use, so a file name like a.pdf isn't one
TLDS = ("com|net|org|tw|cn|hk|mo|jp|kr|info|biz|top|vip|xyz|cc|me|io|co|app|site|online|shop|store|link|club|icu|"
        "live|life|pro|asia|ly|gl|gd|to|ee|sbs|cfd|bond|buzz|win|fun|one|cyou|rest|work|click|tk|ml|ga|cf|gq|pw|"
        "su|ru|in|us|uk|eu|ai|so|la|ws|mobi|taipei|xin|ltd|today|support|help|services|center|vin|best|lat|qpon")
BARE = re.compile(rf"(?<![A-Za-z0-9@.\-/])((?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{TLDS}))(?![A-Za-z0-9-])"
                  r"(?:[/?#][^\s<>\"'，。、）)】」]*)?", re.I)
WORDS = {"finance", "netfix", "binary"}  # ordinary words one letter from a brand (binance, netflix)

GOV_CLAIM = re.compile(r"監理[站所處]|監理服務網|交通部|公路[總]?局|高速公路|國道|健保署|健保費|國稅局|財政部|稅務|綜所稅|"
                       r"牌照稅|燃料稅|罰單|交通違規|違規罰|罰鍰|警政署|刑事局|165\s*(?:反詐|防詐|專線|全民)|地檢署|地方法院|戶政|勞保局|勞動部|"
                       r"普發|數位發展部|衛福部|衛生福利部|內政部|移民署|海關|關務署|監理|稅捐", re.I)
# Being told to act, not a news story about refunds: 請點擊, 請至, 立即, 逾期, "verify your"
ACTION = re.compile(r"請[^。！!？?\n]{0,12}?(?:點|登入|登錄|驗證|認證|繳|更新|填寫|領取|確認|查詢|申請|至|於|前往|下載|加入|"
                    r"回覆|聯繫|聯絡|加)|點[擊選此開]|立即|立刻|儘快|盡快|逾期|以免|否則|未繳|待繳|\b(?:click|tap|verify|"
                    r"pay now|pay (?:the |your )?(?:fee|fine|toll|bill)|update your|sign in|log in|confirm your|act now)\b", re.I)
AUTHORITY = re.compile(r"(?<!\d)165(?!\d)(?=[^\n]{0,40}[\u4e00-\u9fff])|警察|警政署|刑事局|檢察官|地檢署|法院|金管會|監理|國稅局|健保署|銀行|客服|專員|"
                       r"解除分期|帳戶異常|官方", re.I)
LINE_ADD = re.compile(r"加\s*(?:入)?\s*(?:line|賴|ＬＩＮＥ)|line\s*(?:id|帳號|官方)|line\.me/(?:ti/p|r/ti)|lin\.ee/|"
                      r"搜尋\s*(?:line\s*)?id", re.I)


def link_findings(text="", html=None, sender=""):
    """Findings for the links in a message: its text, or its HTML, and the sender's address if it has one."""
    found, seen = [], set()
    sender_domain = sender.rpartition("@")[2].strip(" >").lower()
    message = normalize(text or "")
    urls = egress_urls(message) + [m.group(0) for m in BARE.finditer(message)]
    root = document(html) if html else None
    anchors = [] if root is None else [(a.get("href") or "", normalize(a.text_content())) for a in root.iter("a")]
    if root is not None:
        message = normalize(f"{message}\n{root.text_content()}")
        urls += [h for h, _ in anchors]
    hosts = [h for h in (host(u) for u in urls) if h]

    def add(technique, severity, why):
        if (technique, why) not in seen and len(found) < 6:
            seen.add((technique, why))
            found.append(finding("link", technique, severity, {"part": "links", "selector": "", "start": 0, "end": 0},
                                 why, ()))

    for url in urls:
        if url.lower().startswith(("http:", "https:")) and re.match(r"[^@]*\.[^@]*@", authority(url)):
            # https://www.gov.tw@evil.example goes to evil.example; user@example.com is only a user name
            add("userinfo_trick", "high", f"{host(url)} (the part before @ is only a disguise)")
    for h in dict.fromkeys(hosts):
        imitated = imitates(h)
        if fake_government(h):
            add("fake_government", "high", h)
        elif imitated:
            add("lookalike", "high", f"{h} (imitates {imitated})")
        elif is_ip(h):
            private = ipaddress.ip_address(h.strip("[]")).is_private
            add("ip_address", "medium" if ACTION.search(message) and not private else "low", h)
        elif "xn--" in h:
            add("international_address", "low", h)
        if site(h) in SHORTENERS or h in SHORTENERS:
            add("shortener", "low", h)

    elsewhere = [h for h in hosts if not official_gov(h) and not any(owned(h, ds, country=False) for ds in SITES.values())]
    if (GOV_CLAIM.search(message) and ACTION.search(message) and elsewhere and not official_gov(sender_domain)):
        add("claims_government", "medium", elsewhere[0])
    for names, domains in SITES.items():
        claimed = any(re.search(rf"[【\[［〔(（]\s*{re.escape(n)}[^】\]］〕)）]{{0,6}}[】\]］〕)）]", message, re.I)
                      or message.lstrip().lower().startswith(n) for n in names)
        stray = [h for h in hosts if not owned(h, domains, country=False) and not official_gov(h)]
        if claimed and stray and ACTION.search(message) and not owned(sender_domain, domains, country=False):
            words = {d.split(".")[0] for d in domains}
            borrowed = [h for h in stray if words & set(re.split(r"[.\-_]", h))]  # post-tw.top for post.gov.tw
            if borrowed:
                add("lookalike", "high", f"{borrowed[0]} (imitates {domains[0]})")
            else:
                add("claims_brand", "medium", f"{stray[0]} (the message claims {names[0]})")
    if AUTHORITY.search(message) and LINE_ADD.search(message) and (ACTION.search(message) or URGENCY_ZH.search(message)) \
            and not any(owned(sender_domain, ds, country=False) for ds in SITES.values()):  # a bank's own newsletter
        add("line_handoff", "medium", "asks to add a LINE account")
    for href, shown in anchors:  # a link that shows a bank's or the government's address but goes elsewhere
        shown = shown.strip()
        s = host(shown) if BARE.fullmatch(shown) or re.match(r"https?://\S+$", shown, re.I) else ""
        real = PROTECTED.get(site(s)) or ((site(s),) if official_gov(s) else None)
        h = host(href)
        if s and h and real and not owned(h, real, country=False) and not owned(sender_domain, real, country=False):
            weighty = official_gov(s) or any(owned(s, ds, country=False) for ds in SITES.values())
            add("shown_address_differs", "high" if weighty else "medium", f"shows {s}, goes to {h}")
    return found


def host(url):
    """The lowercased host of a URL or bare address, or ""."""
    url = url.strip()
    if not re.match(r"[a-z][a-z0-9+.-]*://|//", url, re.I):
        url = f"http://{url}"
    try:
        h = (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return ""
    return h if re.fullmatch(r"[a-z0-9.-]+|\[[0-9a-f:.]+\]", h) else ""


def authority(url):
    """The part of a web link between // and the path, up to the first character an address can't hold."""
    m = re.match(r"(?:https?:)?//([\x21-\x7e]*?)(?:[/?#\\]|[^\x21-\x7e]|$)", url.strip(), re.I)
    return m.group(1) if m else ""


def is_ip(h):
    try:
        ipaddress.ip_address(h.strip("[]"))
        return True
    except ValueError:
        return False


def official_gov(h):
    return bool(h) and (h.endswith((".gov.tw", ".gov.taipei")) or h in ("gov.tw", "gov.taipei")
                        or re.search(r"(?:^|\.)gov(?:\.[a-z]{2})?$", h) is not None)


def fake_government(h):
    """An address posing as a Taiwan government site: gov-tw.vip, mvdis-tw.com, www.gov.tw.pay-fine.top."""
    if official_gov(h) or is_ip(h):
        return False
    tokens = set(re.split(r"[.\-_]", h)) - {""}
    gov = "gov" in tokens or tokens & {"govtw", "twgov", "govtaiwan"}
    tw = tokens & {"tw", "taiwan", "govtw", "twgov"}
    return bool(tokens & AGENCY or gov and tw or gov and tokens & AGENCY_WEAK or tw and tokens & AGENCY_WEAK - {"post"})


def imitates(h):
    """The protected domain a host imitates, or None: its name with extra words (esunbank-verify.top), under
    another domain (esunbank.com.tw.xyz.top), with a letter swapped (paypa1.com, rnicrosoft.com) or in Cyrillic."""
    if is_ip(h) or any(owned(h, ds, country=True) for ds in PROTECTED.values()) or owned(h, ALSO_OWNED):
        return None
    labels = [decoded(x) for x in h.split(".")]
    for name, domains in NAMES.items():
        if any(f"-{name}-" in f"-{label}-" and label != name for label in labels) \
                or name in labels and len(name) >= 6 \
                or any(f".{d}." in f".{h}" for d in domains):  # paypal-verify, paypal.evil.top, paypal.com.evil.top
            return domains[0]
    mine = labels[-3] if site(h).count(".") == 2 and len(labels) >= 3 else labels[-2] if len(labels) >= 2 else ""
    for name, domains in NAMES.items():
        if len(name) >= 6 and (looks(mine) == looks(name) or len(name) >= 7 and near(mine, name)):
            return domains[0]
    return None


def decoded(label):
    if label.startswith("xn--"):
        try:
            label = label[4:].encode().decode("punycode")
        except UnicodeError:
            return label
    return fold(label.translate(LOOKALIKE)).lower()


def looks(label):
    """How a name looks: paypa1 and paypal, rnicrosoft and microsoft, g00gle and google are the same."""
    return label.replace("rn", "m").replace("vv", "w").translate(str.maketrans("01i|", "olll"))


def near(a, b):
    """One letter added, dropped, changed or two swapped: ctbcbnak, paypall, esunbnk."""
    if a == b or abs(len(a) - len(b)) > 1 or a in WORDS:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] \
            and a[diff[1]] == b[diff[0]]
    short, long = sorted((a, b), key=len)
    return any(long[:i] + long[i + 1:] == short for i in range(len(long)))
