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
    "支付寶": ("alipay.com",), "支付宝": ("alipay.com",), "街口支付": ("jkopay.com",), "jkopay": ("jkopay.com",),
    "微信": ("wechat.com", "weixin.qq.com", "tencent.com"),
    "京東": ("jd.com",), "京东": ("jd.com",), "中國銀行": ("boc.cn", "bankofchina.com"),
    "中国银行": ("boc.cn", "bankofchina.com"), "工商銀行": ("icbc.com.cn",), "工商银行": ("icbc.com.cn",),
    "招商銀行": ("cmbchina.com",), "招商银行": ("cmbchina.com",), "谷歌": ("google.com", "youtube.com"), "蘋果": ("apple.com",),
    "苹果": ("apple.com",), "微軟": ("microsoft.com", "office.com", "microsoftonline.com"),
    "微软": ("microsoft.com", "office.com", "microsoftonline.com"), "亞馬遜": ("amazon.com",),
    "亚马逊": ("amazon.com",),
}
# Stick to the listed sender domains for these brands: post.japanpost.jp doesn't imply post.uk.
JA_KO_BRANDS = {
    "三菱ufj": ("mufg.jp",), "ゆうちょ": ("jp-bank.japanpost.jp",), "三井住友": ("smbc.co.jp", "smbc-card.com"),
    "楽天": ("rakuten.co.jp", "rakuten-card.co.jp"), "メルカリ": ("mercari.jp", "mercari.com"),
    "ヤマト運輸": ("kuronekoyamato.co.jp",), "日本郵便": ("post.japanpost.jp",),
    "국민은행": ("kbstar.com",), "kb국민은행": ("kbstar.com",), "kb 국민은행": ("kbstar.com",),
    "쿠팡": ("coupang.com",), "네이버": ("navercorp.com",),  # naver.com is free mail
}
BRANDS.update(JA_KO_BRANDS)
# Brands that are also first names or words: on their own ("Chase"), they claim the brand only from a lookalike
# domain ("chase-alerts.example"), since a friend named Chase writes from chase.miller@gmail.com.
NAMES = {"chase", "apple", "meta", "norton", "steam", "ledger", "tether", "玉山", "蘋果", "苹果", "楽天"}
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
# A brand and words like "support" can run together without spaces in a display name.
CJK = re.compile(r"[\u4e00-\u9fff]")
KANA = re.compile(r"[\u3040-\u30ff]")
HANGUL = re.compile(r"[\uac00-\ud7a3]")
ZH_GENERIC = re.compile(r"客戶服務|客户服务|客服|服務|服务|中心|通知|安全|團隊|团队|帳戶|账户|帳號|账号|商業銀行|商业银行|銀行"
                        r"|银行|官方|系統|系统|支付|會員|会员|小組|小组|部門|部门|股份有限公司|有限公司|公司|網路|网络|線上|在线"
                        r"|信用卡|國際|国际|商城|購物|购物|網|网")
JA_GENERIC = re.compile(r"お客さま|お客様|カスタマー|サポート|センター|サービス|セキュリティ|アカウント|カード|市場|公式"
                        r"|株式会社|事務局|お知らせ|配送|チーム|ダイレクト")
KO_GENERIC = re.compile(r"고객|센터|지원|서비스|보안|계정|카드|은행|공식|주식회사|안내|배송|알림|멤버십|팀")
URGENCY_ZH = re.compile(
    r"(?:帳戶|账户|帳號|账号|信用卡|卡片|會員|会员)\S{0,6}?(?:凍結|冻结|停用|鎖定|锁定|暫停|暂停|封鎖|封锁|限制|註銷|注销|關閉|关闭)"
    r"|立即(?:驗證|验证)|最[後后](?:通知|警告|提醒|期限)|異常(?:登入|登錄|活動)|异常(?:登录|活动)"
    r"|(?:24|48|72)\s*小[時时][內内](?!(?:出貨|出货|到貨|到货|送達|送达|發貨|发货|回覆|回复))|(?:付款|支付|扣款)失[敗败]|逾期未[繳缴]"
    r"|(?:驗證|验证|更新|確認|确认)(?:您|你)的(?:帳戶|账户|帳號|账号|身分|身份|付款|支付)"
    r"|包裹(?:無法投遞|无法投递|配送失敗|配送失败|地址不完整|地址不全)|地址(?:不完整|不全)"
    r"|補繳運費|补缴运费|運費(?:未繳|未缴|逾期未繳|逾期未缴)")
LURE_ZH = re.compile(r"恭喜(?:您|你)?(?:獲得|获得|中獎|中奖|得獎|得奖|被選中|被选中)|(?:領取|领取)(?:獎品|奖品|獎金|奖金|禮品|礼品)"
                     r"|免[費费](?:贈送|赠送|領取|领取)|日[賺赚]|高[額额]回[報报]|穩[賺赚]|稳赚|保[證证]獲利|保证获利"
                     r"|投[資资]機會|投资机会|在家工作|輕鬆兼職|轻松兼职")
# A deadline needs an action: shops also promise to ship or deliver within 24 hours.
URGENCY_JA = re.compile(
    r"(?:アカウント|口座|カード)(?:\s*の?\s*(?:ご?利用|使用))?\s*[がはを]?\s*(?:一時(?:的に)?|永久に)?\s*(?:停止|凍結|ロック|制限|無効化)"
    r"(?!\s*[をが]?\s*解除(?:しました|されました))"
    r"|(?:支払い|決済|引き落とし)\s*[にがは]?\s*(?:失敗|拒否|(?:確認)?できません|エラー)"
    r"|本人(?:確認|認証)\s*(?:が必要|を\s*(?:行って|完了して|して)ください|[のを]\s*お願い)"
    r"|(?:至急|今すぐ|直ちに|(?:24|48|72)\s*時間以内に?)\s*(?:アカウントを|口座を)?\s*"
    r"(?:(?:本人確認|ご?確認|認証|更新|ログイン|お支払い|対応)\s*(?:(?:を\s*完了して|して)?ください|が必要|$)"
    r"|再配達\s*(?:を\s*申し込んで|の手続きをして)ください)"
    r"|(?:本日(?:中)?に?|まもなく)\s*(?:有効)?期限が?切れ|(?:保管|有効)期限が\s*(?:迫って|切れ|本日|まもなく)"
    r"|再配達\s*(?:には|のために)?\s*(?:手数料|料金|送料)\s*(?:のお?支払い|が必要)", re.MULTILINE)
URGENCY_KO = re.compile(
    r"(?:계정|계좌|카드)(?:\s*(?:사용|이용))?(?:\s*[이가은는을를])?\s*(?:일시(?:적으로)?|영구적으로)?\s*"
    r"(?:정지|중지|중단|동결|잠금|잠겼|잠겨|제한|차단|비활성화)(?!\s*[이가]?\s*해제되)"
    r"|(?:결제|납부|출금)(?:\s*[이가에])?\s*(?:실패|거절|오류|되지\s*않)"
    r"|(?:오늘|금일|곧)\s*(?:유효\s*기간이?\s*)?만료|(?:보관|유효)\s*기간이?\s*(?:곧|오늘|금일)?\s*만료"
    r"|본인\s*(?:인증|확인)\s*이\s*필요"
    r"|(?:본인\s*(?:인증|확인)|재배송을?\s*위해\s*(?:(?:배송비|수수료)(?:\s*를)?\s*(?:결제|납부)|주소(?:\s*를)?\s*확인)"
    r"|(?:즉시|지금\s*바로|(?:24|48|72)\s*시간\s*이내에?)\s*(?:계정(?:\s*을)?\s*)?(?:확인|인증|갱신|로그인|결제|재배송(?:\s*을)?\s*신청))"
    r"(?:\s*[을를])?\s*(?:완료|진행)?(?:하세요|해\s*주세요|하십시오|해야)")
LURE_JA = re.compile(r"当選(?:しました|されました|おめでとう|のお知らせ)|(?:円|賞品|景品)が当たりました"
                     r"|(?:賞金|景品|当選金|還付金|返金)\s*をお?受け取(?:りください|ってください|るには|る$)"
                     r"|(?:未受領|未請求)の(?:還付金|返金|当選金)|還付金があります|返金を申請してください", re.MULTILINE)
LURE_KO = re.compile(r"당첨(?:되셨|되었|됐|을?\s*축하)|(?:경품|상품권|상금|당첨금|환급금|환불금)(?:\s*[을를])?\s*"
                     r"(?:(?:수령|신청)하세요|받으세요|받기)|(?:미수령|미지급|숨은)\s*(?:환급금|환불금|당첨금)"
                     r"|환급금이\s*(?:발생|있습니다)")
LOGIN_LINK = re.compile(r"リンク\s*(?:から|より)\s*ログイン\s*して\s*本人(?:確認|認証)"
                        r"|링크\s*(?:에서|로|를\s*통해)\s*로그인\s*(?:하여|해서|후)\s*본인\s*(?:인증|확인)")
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
    if (brand in NAMES and normalize(name).strip(" .").lower() == brand and brand not in domain
            and not any(d.split(".")[0] in domain for d in BRANDS[brand] if len(d.split(".")[0]) >= 4)):
        brand = None  # "Chase <chase.miller@gmail.com>": a person
    if brand and domain and not owned(domain, BRANDS[brand], country=brand not in JA_KO_BRANDS):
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
    # Folding accents also drops kana voicing marks and breaks Hangul syllables into letters.
    message = f"{normalize(subject)}\n{body}"
    folded = fold(message)
    if (URGENCY.search(folded) or URGENCY_INTL.search(folded) or URGENCY_ZH.search(folded)
            or URGENCY_JA.search(message) or URGENCY_KO.search(message)):
        weak.append(("urgency", "pressure: an account blocked, a payment failed, act now"))
        if LOGIN_LINK.search(message):
            weak.append(("login_link", "asked to sign in through a link to verify identity"))
    if (LURE.search(folded) or LURE_INTL.search(folded) or LURE_ZH.search(folded)
            or LURE_JA.search(message) or LURE_KO.search(message)):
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
    name = normalize(re.sub("[\u2122\u00ae\u00a9\u2120]", "", name)).translate(LOOKALIKE)
    name = name.rpartition(" via ")[2]
    native = name.lower()
    name = fold(name)
    for variant in (name, re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name), name.replace("I", "l")):  # PaypaI
        words = re.findall(r"[a-z0-9]+", variant.lower())
        for brand in BRANDS:
            b = brand.split()
            for i in range(len(words) - len(b) + 1):
                if words[i:i + len(b)] == b and all(w in GENERIC for w in words[:i] + words[i + len(b):]):
                    return brand
    for brand in BRANDS:
        if brand in native and (CJK.search(brand) or KANA.search(brand) or HANGUL.search(brand)):
            rest = native.replace(brand, " ")
            for generic in (ZH_GENERIC, JA_GENERIC, KO_GENERIC):
                rest = generic.sub(" ", rest)
            if all(w in GENERIC for w in re.findall(r"[^\W_]+", fold(rest))):  # "中國信託 客服", not "玉山登山社"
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


def owned(domain, domains, *, country=True):
    """The domain or a subdomain, optionally the same name under a country domain (paypal.de, amazon.co.uk)."""
    return any(domain == d or domain.endswith("." + d)
               or country and re.fullmatch(rf"(?:[\w-]+\.)*{re.escape(d.split('.')[0])}\.(?:com?\.)?[a-z]{{2}}", domain)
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
    return sum(len(n) for t, _, region in nodes if region and not region[1].startswith(("attr_", "html_comment", "link_text", "marker_tag"))
               for n in [normalize(t)] if n not in visible)
