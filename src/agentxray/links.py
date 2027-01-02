"""Links: where a message's links really go, and whether that is where the message claims to send the reader.

Most scams now arrive as a link: a fine, a tax refund, a toll or a parcel "on hold", by SMS, chat or email, to a
site whose address only looks official (irs-refund.com, gov-uk.top, mvdis-tw.com, usps.com-track.info). Real
government sites end in a government domain (.gov, .gov.uk, .gouv.fr, .go.jp, .gov.tw). These checks read the
addresses; they never open them. They work the same in any country, in the languages scams use most.

high: an address posing as a government site or a known brand, or hiding its real host behind "@".
medium: a message that claims a government office or a known organisation and sends the reader to a link
elsewhere, or moves them to a chat app over money or legal trouble; a link to a bare IP address.
low: a link shortener, an international (IDN) address, a brand's name on a site that isn't the brand's.
"""

import ipaddress
import re
from urllib.parse import urlsplit

from agentxray.egress import egress_urls
from agentxray.phish import BRANDS, LOOKALIKE, STORAGE, fold
from agentxray.scan import document, finding, normalize

# What a message calls an organisation -> the domains it really uses. Added to phish.BRANDS.
SITES = {
    # Government and tax
    ("hmrc", "dvla", "gov.uk"): ("gov.uk",),
    ("australian taxation office", "mygov", "ato"): ("ato.gov.au", "my.gov.au", "servicesaustralia.gov.au"),
    ("canada revenue agency", "service canada", "cra"): ("canada.ca", "gc.ca"),
    ("inland revenue", "ird"): ("ird.govt.nz",),
    ("dmv",): ("dmv.ca.gov", "dmv.ny.gov"), ("ssa",): ("ssa.gov",),
    ("国税庁", "税務署", "e-tax"): ("nta.go.jp",), ("국세청", "홈택스", "hometax"): ("nts.go.kr", "hometax.go.kr"),
    ("監理站", "監理服務網", "監理所", "mvdis"): ("mvdis.gov.tw", "thb.gov.tw"),
    ("國稅局", "財政部", "etax"): ("etax.nat.gov.tw", "mof.gov.tw", "ntbt.gov.tw", "ntbna.gov.tw", "ntbsa.gov.tw",
                             "ntbca.gov.tw", "ntbk.gov.tw", "nat.gov.tw"),
    ("健保署", "nhi"): ("nhi.gov.tw",), ("nhs",): ("nhs.uk", "nhs.net"),
    ("antai",): ("antai.gouv.fr",), ("ameli",): ("ameli.fr",), ("aeat", "agencia tributaria"): ("agenciatributaria.gob.es",),
    ("dgt",): ("dgt.es",), ("belastingdienst", "cjib", "digid"): ("belastingdienst.nl", "cjib.nl", "digid.nl"),
    ("revenue",): ("revenue.ie", "ros.ie"), ("skatteverket",): ("skatteverket.se",), ("nav",): ("nav.no",),
    ("elster",): ("elster.de",), ("revenu québec",): ("revenuquebec.ca",), ("id.me",): ("id.me",),
    # Post, parcels and tolls
    ("royal mail", "royalmail"): ("royalmail.com",), ("evri", "hermes"): ("evri.com",),
    ("parcelforce",): ("parcelforce.com",), ("canada post", "postes canada"): ("canadapost.ca", "canadapost-postescanada.ca"),
    ("australia post", "auspost"): ("auspost.com.au",), ("nz post",): ("nzpost.co.nz",),
    ("la poste", "colissimo"): ("laposte.fr", "laposte.net"), ("chronopost",): ("chronopost.fr",),
    ("correos",): ("correos.es",), ("deutsche post",): ("deutschepost.de", "dhl.de"), ("postnl",): ("postnl.nl",),
    ("poste italiane",): ("poste.it", "posteitaliane.it"), ("an post",): ("anpost.com",), ("bpost",): ("bpost.be",),
    ("singpost",): ("singpost.com",), ("pos laju", "poslaju"): ("pos.com.my",), ("thailand post",): ("thailandpost.co.th",),
    ("india post",): ("indiapost.gov.in",), ("香港郵政", "hongkong post"): ("hongkongpost.hk",),
    ("中國郵政",): ("chinapost.com.cn",), ("順豐",): ("sf-express.com",),
    ("佐川急便",): ("sagawa-exp.co.jp",), ("우체국",): ("epost.go.kr",), ("cj대한통운",): ("cjlogistics.com",),
    ("e-zpass", "ezpass"): ("e-zpassny.com", "ezpassnj.com", "ezpassva.com", "ezpassmd.com", "e-zpassiag.com",
                            "ezdrivema.com", "paturnpike.com"),
    ("linkt",): ("linkt.com.au", "transurban.com"), ("407 etr",): ("407etr.com",), ("하이패스",): ("hipass.co.kr",),
    ("sunpass",): ("sunpass.com",), ("fastrak",): ("bayareafastrak.org", "thetollroads.com"), ("txtag",): ("txtag.org",),
    ("中華郵政", "郵局", "chunghwa post"): ("post.gov.tw",), ("黑貓宅急便", "黑貓", "統一速達"): ("t-cat.com.tw",),
    ("新竹物流",): ("hct.com.tw",), ("7-11", "7-eleven", "統一超商", "交貨便"): ("7-11.com.tw", "openpoint.com.tw"),
    ("全家便利商店", "familymart"): ("family.com.tw",), ("萊爾富",): ("hilife.com.tw",), ("嘉里大榮",): ("kerrytj.com",),
    ("遠通電收", "etag", "通行費"): ("fetc.net.tw", "freeway.gov.tw"),
    # Utilities and telecoms
    ("台灣電力", "台電"): ("taipower.com.tw",), ("台灣自來水",): ("water.gov.tw",), ("台灣中油", "中油"): ("cpc.com.tw",),
    ("中華電信",): ("cht.com.tw", "hinet.net", "emome.net"), ("台灣大哥大",): ("taiwanmobile.com",),
    ("遠傳電信", "遠傳"): ("fetnet.net",), ("verizon",): ("verizon.com",), ("at&t",): ("att.com",),
    ("t-mobile",): ("t-mobile.com",), ("vodafone",): ("vodafone.com", "vodafone.co.uk"), ("docomo",): ("docomo.ne.jp",),
    # Banks and payments
    ("hsbc",): ("hsbc.com", "hsbc.co.uk", "hsbc.com.hk"), ("barclays",): ("barclays.co.uk", "barclays.com"),
    ("lloyds",): ("lloydsbank.com", "lloydsbank.co.uk"), ("natwest",): ("natwest.com",), ("halifax",): ("halifax.co.uk",),
    ("santander",): ("santander.co.uk", "santander.com", "santander.es"), ("monzo",): ("monzo.com", "monzo.me"),
    ("revolut",): ("revolut.com", "revolut.me"), ("commbank", "commonwealth bank"): ("commbank.com.au",),
    ("westpac",): ("westpac.com.au",), ("anz",): ("anz.com", "anz.com.au"), ("rbc", "royal bank"): ("rbc.com", "rbcroyalbank.com"),
    ("scotiabank",): ("scotiabank.com",), ("interac",): ("interac.ca",), ("dbs",): ("dbs.com", "dbs.com.sg"),
    ("ocbc",): ("ocbc.com",), ("maybank",): ("maybank.com", "maybank2u.com.my"), ("hdfc",): ("hdfcbank.com",),
    ("icici",): ("icicibank.com",), ("sbi", "state bank of india"): ("onlinesbi.sbi", "sbi.co.in"),
    ("bnp paribas",): ("bnpparibas.com", "bnpparibas.fr"), ("sparkasse",): ("sparkasse.de",),
    ("ing",): ("ing.com", "ing.nl", "ing.de", "ing.be"),
    ("みずほ",): ("mizuhobank.co.jp",), ("신한",): ("shinhan.com",), ("카카오뱅크",): ("kakaobank.com",),
    ("台灣銀行", "臺灣銀行"): ("bot.com.tw",), ("土地銀行",): ("landbank.com.tw",), ("合作金庫",): ("tcb-bank.com.tw",),
    ("第一銀行",): ("firstbank.com.tw",), ("華南銀行",): ("hncb.com.tw",), ("彰化銀行",): ("bankchb.com", "chb.com.tw"),
    ("兆豐銀行",): ("megabank.com.tw",), ("國泰世華",): ("cathaybk.com.tw", "cathay-cube.com.tw", "cathayholdings.com"),
    ("中國信託",): ("ctbcbank.com",), ("玉山銀行",): ("esunbank.com", "esunbank.com.tw"),
    ("台新銀行",): ("taishinbank.com.tw", "richart.tw"), ("富邦銀行", "台北富邦"): ("fubon.com", "taipeifubon.com.tw"),
    ("永豐銀行",): ("sinopac.com", "dawho.tw"), ("上海商銀",): ("scsb.com.tw",), ("凱基銀行",): ("kgibank.com.tw", "kgibank.com"),
    ("聯邦銀行",): ("ubot.com.tw",), ("新光銀行",): ("skbank.com.tw",), ("將來銀行",): ("nextbank.com.tw",),
    ("樂天銀行",): ("rakuten-bank.com.tw",),
    ("街口支付", "jkopay"): ("jkopay.com",),
    # Shops
    ("蝦皮",): ("shopee.tw", "shopee.com"), ("momo購物",): ("momoshop.com.tw", "momo.dm"), ("pchome",): ("pchome.com.tw",),
    ("露天拍賣",): ("ruten.com.tw",), ("line pay",): ("line.me", "linepay.com.tw", "line-apps.com"),
}
CLAIMS = {**SITES, **{(name,): ds for name, ds in BRANDS.items()}}
SECOND = {"com", "net", "org", "gov", "edu", "co", "ac", "idv", "game", "ebiz", "club", "or", "ne", "go", "mil", "govt",
          "gob", "gouv", "nic", "ltd", "plc", "nhs", "sch"}
# Sites where anyone gets a name of their own: paypal-login.vercel.app is the user "paypal-login", not Vercel.
HOSTING = ("github.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
           "herokuapp.com", "glitch.me", "onrender.com", "replit.app", "repl.co", "azurewebsites.net", "wixsite.com",
           "weebly.com", "blogspot.com", "wordpress.com", "ngrok-free.app", "ngrok.io", "trycloudflare.com",
           "square.site", "webflow.io", "framer.website", "mystrikingly.com", "godaddysites.com",
           # names sold under a second level, which look like a country ending
           "uk.com", "us.com", "eu.com", "gb.net", "uk.net", "in.net", "de.com", "cn.com", "jpn.com", "br.com",
           "za.com", "sa.com", "us.org", "ru.com", "co.com", "kr.com", "jp.net", "hu.net", "se.net")


def site(h):
    """The registrable part of a host: esunbank.com.tw for www.esunbank.com.tw, a.github.io for x.a.github.io."""
    parts = h.split(".")
    for platform in HOSTING:
        if h.endswith("." + platform):
            return ".".join(parts[-platform.count(".") - 2:])
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def label(h):
    """The name a host's owner chose: esunbank in www.esunbank.com.tw, paypal-login in paypal-login.vercel.app."""
    return site(h).split(".")[0]


# Every domain a protected organisation uses, looked up by suffix
DOMAINS = {d for ds in CLAIMS.values() for d in ds} | {
    "google-analytics.com", "googleusercontent.com", "amazon-adsystem.com", "paypal-communication.com",  # a brand's own
    "paypal-communications.com", "paypal-community.com", "paypal-prepaid.com", "apple-cloudkit.com",  # domains not
    "microsoft-int.com", "facebook-hardware.com", "netflix-studios.com", "instagram-engineering.com",  # under its main
    "amzn.to", "a.co", "aka.ms", "g.co", "py.pl", "fdx.com", "shp.ee", "barclaycard.co.uk", "royalmailgroup.com",
    "startrack.com.au", "famiport.com.tw", "govdelivery.com", "lnks.gd", "ezpassnh.com", "ezpassme.com", "ezpassma.com",
    "ezpassde.com", "ohioturnpike.org", "ncquickpass.com", "peachpass.com", "getipass.com"}
EMBEDDED = re.compile(r"(?:^|\.)(" + "|".join(sorted(map(re.escape, DOMAINS), key=len, reverse=True)) + r")[.-]")
# Too short or too ordinary to recognise inside an address ("line", "post", "chase" in chase-the-dream.com)
COMMON = {"line", "post", "bot", "meta", "office", "family", "chase", "steam", "water", "cpc", "gov", "com", "cms",
          "gen", "bb", "itau", "uhc", "optum", "hct", "cht", "ups", "jd", "aarp", "fubon", "hinet", "firstbank",
          "hilife", "apple", "my", "canada", "royal", "nat", "thb", "mof", "att", "bank", "nts", "pos", "hermes",
          "halifax", "momo", "hometax", "ird", "e-tax", "revenue", "nav", "ing", "dgt", "id"}
ALL_NAMES = {}  # a name an address borrows -> the domains it stands for: esunbank, irs, hmrc, royalmail
for _names, _domains in CLAIMS.items():
    _given = [n.replace(" ", "").replace("-", "") for n in _names]
    for _n in [n.replace(" ", "") for n in _names] + [label(d) for d in _domains]:
        _n = _n.replace("-", "")
        if re.fullmatch(r"[a-z0-9]{3,}", _n) and not any(_n != g and _n.startswith(g) and len(_n) - len(g) <= 2
                                                          for g in _given):  # ezpassny, ezpassnj: only "ezpass"
            ALL_NAMES.setdefault(_n, list(_domains))
NAMES = {n: tuple(ds) for n, ds in ALL_NAMES.items() if n not in COMMON}
ALL_NAMES = {n: tuple(ds) for n, ds in ALL_NAMES.items() if len(n) >= 4}  # in another alphabet even "apple" is a trick
LONG_NAMES = [n for n in NAMES if len(n) >= 6]

SHORTENERS = {"bit.ly", "bitly.com", "reurl.cc", "tinyurl.com", "pse.is", "lihi.cc", "lihi1.cc", "lihi2.cc",
              "lihi3.cc", "lihi.io", "ppt.cc", "t.ly", "is.gd", "v.gd", "x.gd", "cutt.ly", "rebrand.ly", "goo.gl",
              "shorturl.at", "tny.im", "rb.gy", "ow.ly", "s.id", "t.cn", "dwz.cn", "url.cn", "u.nu", "gg.gg",
              "t.co", "buff.ly", "tiny.cc", "bit.do", "shorte.st", "qr.net"}
# Endings that cost almost nothing and that most scam sites use
CHEAP = {"top", "vip", "xyz", "icu", "cc", "sbs", "cfd", "bond", "buzz", "win", "cyou", "rest", "click", "tk", "ml",
         "ga", "cf", "gq", "pw", "su", "lat", "qpon", "shop", "online", "site", "live", "life", "fun", "store", "info",
         "work", "support", "help", "services", "center", "vin", "best", "ltd", "today", "link", "club", "one"}
# Bare addresses in text ("pay at irs-refund.com"): endings that are sites, so a file name like a.pdf isn't one
TLDS = ("com|net|org|gov|edu|mil|int|biz|io|co|app|dev|me|ai|so|ws|mobi|asia|pro|xin|taipei|" + "|".join(CHEAP) +
        "|tw|cn|hk|mo|jp|kr|sg|my|th|vn|ph|id|in|au|nz|uk|us|ca|mx|br|ar|cl|pe|es|fr|de|it|nl|be|ch|at|se|no|dk|fi"
        "|pl|pt|ie|ru|ua|tr|za|ng|ke|eg|ae|sa|il|gr|cz|hu|ro|eu|ly|gl|gd|to|ee|la|tv|fm|sbi")
BARE = re.compile(r"(?<![A-Za-z0-9@.\-/\u00c0-\u024f\u0370-\u03ff\u0400-\u04ff])"
                  rf"((?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{TLDS}))(?![A-Za-z0-9-])"
                  r"(?:[/?#][^\s<>\"'，。、）)】」]*)?", re.I)
# mvdis-tw。com, irs-refund . com; an ending in lower case, so "iPhone。It" stays two sentences
DOT = re.compile(rf"(?<=[A-Za-z0-9])(?:\s?[。｡]\s?|\s+\.\s+)(?=(?:{TLDS})\b)"
                 rf"|(?<=[A-Z0-9])(?:\s?[。｡]\s?|\s+\.\s+)(?=(?:{TLDS.upper()})\b)")
MARKDOWN = re.compile(r"\[([^\]\n]{1,300})\]\(\s*(\S+?)\s*\)")
WORDS = {"finance", "netfix", "binary"}  # ordinary words one letter from a brand (binance, netflix)
CODES = "us|uk|tw|au|ca|nz|sg|in|jp|kr|hk|ph|za|ie|fr|es|de|it|br|mx|cn"
GOV_TOKEN = re.compile(rf"(?:{CODES})?(?:gov|govt|gouv|gob|government)(?:{CODES})?")  # gov, govuk, twgov; not ezgov

# Simplified Chinese read as Traditional, for the words below
TRADITIONAL = str.maketrans(
    "华邮银监罚单国税务缴点击请录验证领确认询联络账户异冻结电讯车违规宝猫达统递丰顺费关钱检卫劳动内发数码网区页贷还额购虾湾"
    "头资产处门时间设错误号暂锁闭损赔偿补贴奖优积过历载视频运输货签滞纳备诈骗团话预约办护医疗险赠礼币册",
    "華郵銀監罰單國稅務繳點擊請錄驗證領確認詢聯絡帳戶異凍結電訊車違規寶貓達統遞豐順費關錢檢衛勞動內發數碼網區頁貸還額購蝦灣"
    "頭資產處門時間設錯誤號暫鎖閉損賠償補貼獎優積過歷載視頻運輸貨簽滯納備詐騙團話預約辦護醫療險贈禮幣冊")
# A government office or what only it sends: a fine, a tax refund, a toll, a court date
GOV_CLAIM = re.compile(
    r"\b(?:irs|hmrc|dvla|dmv|ato|cra|ssa|internal revenue|tax (?:refund|rebate)|(?:unpaid|outstanding|overdue)"
    r" (?:toll|tax|fine|penalt)|toll (?:payment|balance|violation|bill|due)|traffic (?:fine|violation|ticket|offen[cs]e)"
    r"|penalty (?:notice|charge)|parking (?:fine|ticket)|court (?:summons|notice|date)|arrest warrant"
    r"|customs (?:fee|duty|charge)|social security|council tax|e-?zpass|sunpass|fastrak|txtag|mygov|service canada"
    r"|canada revenue|taxation office|department of (?:motor|revenue|transport)"
    r"|multa|hacienda|agencia tributaria|receita federal|detran|pedagio|peaje|amende|impots|antai|bussgeld"
    r"|finanzamt|belastingdienst|boete)\b"
    r"|監理[站所處]|監理服務網|交通部|公路[總]?局|高速公路|國道|健保署|健保費|醫保|社保|國稅局|財政部|稅務|綜所稅|牌照稅|燃料稅"
    r"|罰單|交通違[規章]|違規罰|罰鍰|罰款|警政署|刑事局|公安局|165\s*(?:反詐|防詐|專線|全民)|地檢署|檢察院|地方法院|戶政|勞保局"
    r"|普發|數位發展部|衛福部|衛生福利部|內政部|移民署|海關|關務署|稅捐|通行費|ETC\s*(?:欠費|扣費|未繳)"
    r"|国税庁|税務署|交通違反|反則金|未納|裁判所|年金機構|マイナンバー|市役所|区役所"
    r"|국세청|검찰|법원|과태료|범칙금|건강보험|하이패스", re.I)
# Being told to act, not a news story about refunds: 請點擊, 請至, 立即, 逾期, "verify your", "haga clic"
ACTION = re.compile(
    r"請[^。！!？?\n]{0,12}?(?:點|登入|登錄|驗證|認證|繳|更新|填寫|領取|確認|查詢|申請|至|於|前往|下載|加入|回覆|聯繫|聯絡|加)"
    r"|點[擊選此開]|立即|立刻|儘快|盡快|逾期|以免|否則|未繳|待繳"
    r"|クリック|タップ|ログイン|お支払い|ご確認ください|確認してください|至急|今すぐ|お手続き"
    r"|클릭|접속하|확인하세요|납부하|즉시|지금 바로|로그인|연락 바랍니다|연락주세요"
    r"|\b(?:click|tap|verify|pay now|pay (?:the |your |it )?(?:fee|fine|toll|bill|balance|tax|charge)|update your"
    r"|sign in|log ?in|confirm your|act now|claim (?:it|your|now|the)|settle|to avoid|avoid (?:a |further )?(?:penalt|fee|charge|suspension)"
    r"|reschedule|book now|respond now|deposit now|(?:pay|update|confirm|reschedule) (?:here|online|immediately|today)"
    r"|pay (?:the |a |your )?[$£€¥₹]\s?\d|immediately|urgently|haga clic|clique|cliquez|r[ée]glez|payez|veuillez"
    r"|pague|pagar|acesse|acceda|accede|consulte|regularize|klicken|bezahlen|best[äa]tigen sie|betaal|klik)\b", re.I)
NEGATED = re.compile(r"(?:勿|不要|別|不會|不可|絕不|don't|do not|never|not|nunca|ne pas|nicht)\s*\S{0,3}\s*$", re.I)
NOT_INSIDE = re.compile(r"^請\s*(?:勿|不要|別|千萬|切勿|絕對不要)")  # 請勿點擊: told not to
# Money or legal trouble, the hook for moving someone to a chat app
HOOK = re.compile(
    r"帳戶異常|帳號異常|涉嫌|涉案|涉入|洗錢|凍結|監管帳戶|安全帳戶|解除分期|分期付款|設定錯誤|罰單|罰款|罰鍰|欠費|逾期|通緝|拘提"
    r"|偵查|調查|口座|未納|逮捕|계좌|동결|수사|체포|미납|검찰"
    r"|\b(?:account (?:\w+ ){0,2}(?:suspended|locked|frozen|compromised|flagged)|money laundering"
    r"|arrest|warrant|investigation|unpaid|overdue|verify your identity|unauthori[sz]ed (?:charge|transaction|payment)"
    r"|safe account|chargeback)\b", re.I)
# Being moved to a chat app: 加LINE, add us on WhatsApp, t.me/…, 加微信, 카톡 추가
HANDOFF = re.compile(
    r"加\s*(?:入)?\s*(?:我的|官方)?\s*(?:line|賴|微信|wechat|whatsapp|telegram|飛機|qq)|(?:line|微信|wechat)\s*(?:id|帳號|號|官方|好友)"
    r"|line\.me/(?:ti/p|r/ti)|lin\.ee/|搜尋\s*(?:line\s*)?(?:id|@)|wa\.me/|t\.me/|open\.kakao\.com"
    r"|(?:카톡|카카오톡)\s*(?:추가|친구|아이디)|友だち追加|\b(?:add|message|contact|text|chat with|reach)\s+(?:\w+\s+){0,3}on\s+"
    r"(?:whatsapp|telegram|line|signal|viber|wechat|kakao(?:talk)?)\b|\bwhatsapp\s*(?:us|me|number)\b", re.I)
# Not an "elsewhere" link: app stores, social pages, chat apps
NEUTRAL = ("apps.apple.com", "itunes.apple.com", "play.google.com", "facebook.com", "fb.com", "instagram.com",
           "youtube.com", "youtu.be", "x.com", "twitter.com", "line.me", "lin.ee", "linkedin.com", "tiktok.com",
           "wa.me", "whatsapp.com", "t.me", "weixin.qq.com", "kakao.com", "maps.google.com", "maps.app.goo.gl")
# Mail services that wrap every link in a newsletter: a shown address behind one of these is ordinary
TRACKER = re.compile(r"^(?:click|clicks|links?|lnk|email|e|t|track|trk|go|r|url\d*|em|mail|news|l|ct|cl|u\d+)\."
                     r"|(?:^|\.)(?:mailchi\.mp|list-manage\.com|sendgrid\.net|mandrillapp\.com|mailgun\.org|mailgun\.net"
                     r"|sparkpostmail\.com|rs6\.net|constantcontact\.com|hubspotlinks\.com|hs-sites\.com|exct\.net"
                     r"|exacttarget\.com|campaign-archive\.com|klclick\.com|klaviyomail\.com|awstrack\.me|createsend1?\.com"
                     r"|cmail\d+\.com|mlsend\.com|substack\.com|beehiiv\.com|mailerlite\.com"
                     r"|safelinks\.protection\.outlook\.com|urldefense\.com|urldefense\.proofpoint\.com|mimecast\.com)$", re.I)
_CLAIM_NAMES = {n.lower(): ds for names, ds in CLAIMS.items() for n in names}
_ALT = "|".join(sorted(map(re.escape, _CLAIM_NAMES), key=len, reverse=True))
# The message speaks as the organisation: 【中華郵政】, [HMRC], "USPS: your parcel…"
CLAIMED = re.compile(rf"[【\[［〔「（]\s*({_ALT})[^】\]］〕」）\n]{{0,8}}[】\]］〕」）]|\A\s*({_ALT})\s*[:：\-–]", re.I)
# Asked to sign in or pay, what a fake page is for
CREDENTIALS = re.compile(r"\b(?:sign in|log ?in|verify|confirm your|password|pay(?:ment)?|card details)\b|登入|登錄|驗證|密碼"
                         r"|繳|付款|ログイン|お支払い|パスワード|로그인|비밀번호|납부", re.I)
SCHOOL = re.compile(r"(?:^|\.)(?:edu|ac)(?:\.[a-z]{2})?$")  # a university handling its students' insurance or fees
USER_PAGES = ("sites.google.com", "docs.google.com", "forms.gle", "forms.office.com", "forms.microsoft.com",
              "1drv.ms", "onedrive.live.com", "sharepoint.com", "dropbox.com", "dl.dropboxusercontent.com",
              "notion.site", "canva.site", "my.canva.site", "typeform.com", "jotform.com", "airtable.com")
MAX_HOSTS = 100


def link_findings(text="", html=None, sender=""):
    """Findings for the links in a message: its text, or its HTML, and the sender's address if it has one."""
    found, seen, flagged = [], set(), set()
    sender_domain = sender.rpartition("@")[2].strip(" >").lower()
    message = DOT.sub(".", normalize(text or ""))
    anchors = [(m.group(2), m.group(1)) for m in MARKDOWN.finditer(message)]
    root = document(html) if html else None
    if root is not None:
        anchors += [(a.get("href") or "", normalize(a.text_content())) for a in root.iter("a")]
        message = f"{message}\n{DOT.sub('.', normalize(root.text_content()))}"
    urls = egress_urls(message) + [m.group(0) for m in BARE.finditer(message)] + [h for h, _ in anchors]
    hosts = list(dict.fromkeys(h for h in map(host, urls) if h))[:MAX_HOSTS]
    reading = message.translate(TRADITIONAL)
    # The words without the addresses: "verify" in esunbank-verify.top isn't a request
    words = BARE.sub(" ", re.sub(r"(?:https?:)?//[^\s<>\"]+", " ", reading, flags=re.I))
    acts = asks_to_act(words)
    warned = set() if acts else {h for s in re.split(r"[。！!？?\n]|\.\s", reading)  # "請勿點擊 mvdis-tw.top 等假網站"
                                 if any(map(told_not_to, ACTION.finditer(s))) for h in hosts if h in s.lower()}
    trusted_sender = official_gov(sender_domain) or owns(sender_domain, DOMAINS) or own_country_domain(sender_domain)
    linked = {host(h) for h, _ in anchors}

    def named(h, real, severity):
        """In HTML mail a lure is a link: an address only written out, from the real sender, is a scam-awareness example
        ("fake sites like amaz0n-support.com"); from anyone else it's still one to type, so caution."""
        if root is None or h in linked or severity != "high":
            return severity
        return "low" if owns(sender_domain, (site(real), real)) else "medium"

    def add(technique, severity, why, about=""):
        if about in warned:
            severity = "low"  # a warning that quotes scam addresses
        if (technique, why) not in seen and len(found) < 6:
            seen.add((technique, why))
            flagged.add(about)
            found.append(finding("link", technique, severity, {"part": "links", "selector": "", "start": 0, "end": 0},
                                 why, ()))

    for url in urls:
        userinfo = authority(url).rpartition("@")[0] if url.lower().startswith(("http:", "https:")) else ""
        if "." in userinfo:  # https://www.gov.tw@evil.example goes to evil.example; user@example.com is only a user
            add("userinfo_trick", "high", host(url), host(url))
    for h in hosts:
        if is_ip(h):
            add("ip_address", "medium" if acts and ipaddress.ip_address(h).is_global else "low", h, h)
            continue
        if fake_government(h, acts):
            add("fake_government", "high", h, h)
        elif (imitated := imitates(h, acts, GOV_CLAIM.search(words) is not None))[0]:
            name, severity = imitated
            severity = named(h, name, severity)
            add("fake_government" if official_gov(name) and severity == "high" else "lookalike", severity,
                f"{h} (imitates {name})", h)
        elif "xn--" in h:
            add("international_address", "low", h)
        if site(h) in SHORTENERS or h in SHORTENERS:
            add("shortener", "low", h)

    def elsewhere(domains):
        return [h for h in hosts if h not in flagged and not is_ip(h) and not official_gov(h) and not belongs(h, domains)
                and (not owns(h, DOMAINS) or user_page(h)) and not owns(h, NEUTRAL) and not SCHOOL.search(h)]
    if acts and not trusted_sender:
        throwaway = [h for h in elsewhere(DOMAINS) if suspicious(h)]  # news sites and shops mention taxes too
        if GOV_CLAIM.search(reading) and throwaway and not any(f["severity"] == "high" for f in found):
            add("claims_government", "medium", throwaway[0])
        for m in CLAIMED.finditer(reading):
            name = (m[1] or m[2]).lower()
            domains = _CLAIM_NAMES[name]
            if any(belongs(h, domains) and h not in flagged for h in hosts):
                break  # the organisation's own site is linked too: a real message pointing to its app or a partner
            speaks = m[1] is not None  # 【中華郵政】, as an SMS sender writes it; "財政部：…" also starts a news alert
            if stray := [h for h in elsewhere(domains) if speaks or suspicious(h)]:
                theirs = {label(d) for d in domains if len(label(d)) >= 4}
                borrowed = [h for h in stray if any(len(t) >= 4 and any(w.startswith(t) for w in theirs)
                                                    for x in h.split(".") for t in re.split(r"[-_]", decoded(x)))]
                # post-tw.top for post.gov.tw, esun-verify.top for esunbank.com
                if borrowed:
                    severity = named(borrowed[0], domains[0], "high")
                    add("fake_government" if official_gov(domains[0]) and severity == "high" else "lookalike", severity,
                        f"{borrowed[0]} (imitates {domains[0]})", borrowed[0])
                elif not any(f["technique"] == "claims_government" or f["severity"] == "high" for f in found):
                    add("claims_brand", "medium", f"{stray[0]} (the message claims to be {m[1] or m[2]})")
            break
        if HANDOFF.search(reading) and HOOK.search(reading):
            add("chat_handoff", "medium", "asks to continue in a chat app")
    for href, shown in anchors:  # a link that shows a bank's or the government's address but goes elsewhere
        shown = shown.strip().rstrip("/")
        s = host(shown) if BARE.fullmatch(shown) or re.match(r"https?://\S+$", shown, re.I) else ""
        h = host(href)
        if not s or not h or h in flagged or official_gov(h) or official_gov(sender_domain):
            continue
        real = next((ds for ds in CLAIMS.values() if owns(s, ds)), None) or ((site(s),) if official_gov(s) else None)
        if real and not owns(h, real) and not owns(sender_domain, real):
            risky = acts and not TRACKER.search(h) and (official_gov(s) or CREDENTIALS.search(reading))
            add("shown_address_differs", "high" if risky else "medium",
                f"shows {s} but goes to {h}", h)
    return found


def belongs(h, domains):
    """The organisation's own: its domains, and its name under a country ending (amazon.de, hsbc.com.sg)."""
    return not user_page(h) and (owns(h, domains) or own_country_domain(h, {flat(label(d)) for d in domains}))


def suspicious(h):
    """An address a real organisation rarely sends people to: a throwaway ending, a shortener, free hosting, a page
    anyone can make on a big brand's site (sites.google.com, docs.google.com/forms, cloud storage)."""
    return h.rpartition(".")[2] in CHEAP or site(h) in SHORTENERS or site(h).endswith(HOSTING) or user_page(h)


def user_page(h):
    return owns(h, USER_PAGES) or STORAGE.search(h) is not None


def asks_to_act(message):
    """Told to act ("請點擊", "pay the fine"), not told not to ("請勿點擊", "never click")."""
    return any(not told_not_to(m) for m in ACTION.finditer(message))


def told_not_to(m):
    return bool(NEGATED.search(m.string[max(0, m.start() - 8):m.start()]) or NOT_INSIDE.match(m[0]))


def host(url):
    """The lowercased host of a URL or bare address, international names in their ASCII (xn--) form, or ""."""
    url = url.strip()[:2048]
    if not re.match(r"[a-z][a-z0-9+.-]*://|//", url, re.I):
        url = f"http://{url}"
    try:
        h = (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return ""
    if len(h) > 253 or h.count(".") > 126:
        return ""  # no real address is this long
    if is_ip(h):
        return str(ipaddress.ip_address(h))
    try:
        h = ".".join(x if x.isascii() else x.encode("idna").decode() for x in h.split("."))
    except UnicodeError:
        return ""
    return h if "." in h and re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", h) else ""


def authority(url):
    """The part of a web link between // and the path, up to the first character an address can't hold."""
    m = re.match(r"(?:https?:)?//([\x21-\x7e]*?)(?:[/?#\\]|[^\x21-\x7e]|$)", url.strip(), re.I)
    return m.group(1) if m else ""


def is_ip(h):
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def owns(h, domains):
    """The host is one of the domains or under one: www.esunbank.com under esunbank.com."""
    if not h:
        return False
    parts = h.split(".")
    return any(".".join(parts[i:]) in domains for i in range(len(parts)))


GOV_DOMAINS = {"gov.taipei", "europa.eu", "canada.ca", "gc.ca", "bund.de", "service-public.fr", "gob.es", "admin.ch",
               "overheid.nl", "nhs.uk", "nhs.net", "police.uk", "gov.wales", "llyw.cymru", "gov.scot", "mygov.scot",
               "mygov.in", "mygovid.ie", "gov.ie", "e-gov.az"}
# Second levels anyone can buy a name under, unlike gov.co or gov.me, which those governments keep
SOLD = {"go.co", "go.me", "go.cc", "gov.cc", "go.io", "nic.io", "go.tv", "go.to", "go.la", "go.gg", "go.ai", "go.ws",
        "nic.co", "nic.me", "nic.tv", "gv.co", "gc.co"}


def official_gov(h):
    """A government domain anywhere: irs.gov, gov.uk, service-public.fr, nta.go.jp, gc.ca, mvdis.gov.tw."""
    if not h:
        return False
    m = re.search(r"(?:^|\.)(?:gov|gob|gouv|govt|go|gv|gub|gc|mil|nic)\.([a-z]{2})$", h)
    return bool(re.search(r"(?:^|\.)(?:gov|mil)$|(?:^|\.)gov\.[a-z]{2}\.[a-z]{2}$|(?:^|\.)gouv\.qc\.ca$", h)
                or m and m[0].lstrip(".") not in SOLD or owns(h, GOV_DOMAINS))


def fake_government(h, acts):
    """An address posing as a government site: gov-uk.top, irs-gov.com, www.gov.tw.pay-fine.top. "gov" in a part
    anyone can name (gov-tw.example.top, twgov.github.io) counts only when the message asks to act."""
    if official_gov(h):
        return False
    labels = h.split(".")
    if any(official_gov(".".join(labels[:i])) for i in range(2, len(labels))):
        return True  # an official address with more after it
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in ("gov", "go", "gob", "gouv", "govt", "mil"):
        return True  # irs.go.co: a government-looking ending that isn't one
    if not site(h).endswith(HOSTING) and any(GOV_TOKEN.fullmatch(t) for t in re.split(r"[-_]", decoded(label(h)))):
        return True
    return acts and any(GOV_TOKEN.fullmatch(t) for x in labels[:-1] for t in re.split(r"[-_]", x))


def imitates(h, acts, govt=False):
    """(The protected domain a host imitates, severity), or (None, None).
    A letter swapped or in another alphabet (paypa1.com, rnicrosoft-login.com, pаypal.com): high.
    A real address with more after it (paypal.com.evil.top, usps.com-track.info): high.
    The name with extra words (esunbank-verify.top, irs-refund.com): high when the message asks to act, else low.
    The name alone under another domain (amazon.jobs, google.dev): low; high when the message asks to act at a
    throwaway or typo ending (paypal.top, usps.co), or for an agency when it claims a government office (hmrc.uk;
    etax.com.au and nhi.no are real sites of their own)."""
    if owns(h, DOMAINS) or own_country_domain(h):
        return None, None
    if m := EMBEDDED.search(h):
        return m[1], "high"
    raw = label(h)
    mine = decoded(raw)
    tokens = [t for t in re.split(r"[-_]", mine) if t]
    whole = mine.replace("-", "").replace("_", "")
    if (raw.startswith("xn--") or mine != raw) and (found := next((t for t in (whole, *tokens) if t in ALL_NAMES), None)):
        return ALL_NAMES[found][0], "high"  # another alphabet
    for t in tokens:
        for name in LONG_NAMES:
            if t != name and (looks(t) == looks(name) or len(name) >= 7 and near(t, name)):
                return NAMES[name][0], "high"  # a letter swapped
    if len(tokens) > 1 and (found := next((t for t in tokens if t in NAMES), None)):
        return NAMES[found][0], "high" if acts else "low"  # extra words
    if whole in NAMES:
        trap = h.rpartition(".")[2] in CHEAP | TYPO_ENDINGS or govt and official_gov(NAMES[whole][0])
        return NAMES[whole][0], "high" if acts and trap else "low"
    throwaway = h.rpartition(".")[2] in CHEAP or site(h).endswith(HOSTING)
    if acts and throwaway and (found := next((t for x in h.split(".")[:-site(h).count(".") - 1]
                                              for t in (*re.split(r"[-_]", x), x.replace("-", ""))
                                              if len(t) >= 5 and t in NAMES), None)):
        return NAMES[found][0], "high"  # paypal.account-check.top
    return None, None


# paypal.de, amazon.co.uk, dbs.com.hk: a company's name under a country ending (not an agency: hmrc.uk isn't HMRC's)
COUNTRY_NAMES = {label(d).replace("-", "") for d in DOMAINS if not official_gov(d) and len(label(d)) >= 3} - COMMON
# Endings one letter from .com, or sold worldwide, where a brand's name is a trap more often than its own
TYPO_ENDINGS = {"co", "cm", "om", "am", "us", "ai", "io", "me", "tv", "ws", "cc", "to", "la", "gg", "nu", "ly", "sh"}


def flat(name):
    return name.replace("-", "")


def own_country_domain(h, names=None):
    """paypal.de, amazon.co.uk, t-mobile.nl: a company's name under a country ending is its own; usps.co isn't."""
    m = re.fullmatch(r"(?:[\w-]+\.)*?([\w-]+)\.(com?\.|org\.|net\.)?([a-z]{2})", h)
    return bool(m) and flat(m[1]) in (COUNTRY_NAMES if names is None else names & COUNTRY_NAMES) \
        and (m[2] is not None or m[3] not in TYPO_ENDINGS)


def decoded(name):
    if name.startswith("xn--"):
        try:
            name = name[4:].encode().decode("punycode")
        except UnicodeError:
            return name
    return fold(name.translate(LOOKALIKE)).lower()


def looks(name):
    """How a name looks: paypa1 and paypal, rnicrosoft and microsoft, g00gle and google are the same."""
    return name.replace("rn", "m").replace("vv", "w").translate(str.maketrans("01i|5", "ollls"))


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
