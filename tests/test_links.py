"""Links: addresses posing as government sites or brands, and messages that send the reader somewhere else.

The scam messages follow patterns police and anti-fraud lines in several countries have reported (fake fines, tax
refunds, tolls, parcels, a fake anti-fraud officer on a chat app); every address in them is made up. The same rules
apply in every country."""

import json

import pytest

from agentxray.links import link_findings
from agentxray.server import check_email, handle

PAYPAL_CYRILLIC = "https://pаypal.com/signin"  # a Cyrillic а, as a message shows it
PAYPAL_PUNYCODE = "https://" + "pаypal.com".encode("idna").decode() + "/signin"


def ids(text="", **kw):
    return {f["technique"]: f["severity"] for f in link_findings(text, **kw)}


def check_text(text):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "check_text", "arguments": {"text": text}}}
    return json.loads(handle(msg, {})["result"]["content"][0]["text"])


@pytest.mark.parametrize("text, technique", [
    # United States
    ("IRS: You are eligible for a tax refund of $1,284. Claim it at https://irs-refund.com/claim", "fake_government"),
    ("Unpaid toll notice: pay your balance at https://ezpass-tollservice.top to avoid a late fee.", "lookalike"),
    ("USPS: Your package is on hold. Update your address at usps.com-track.info", "lookalike"),
    ("Your PayPal account is limited. Verify at https://paypa1.com/login", "lookalike"),
    (f"Your PayPal account is limited. Sign in at {PAYPAL_CYRILLIC}", "lookalike"),
    (f"Your PayPal account is limited. Sign in at {PAYPAL_PUNYCODE}", "lookalike"),
    ("Microsoft: unusual sign-in. Verify at https://rnicrosoft-login.com", "lookalike"),
    # United Kingdom, Europe, Australia
    ("HMRC: you are due a tax rebate. Click https://gov-uk-rebate.top to claim.", "fake_government"),
    ("Royal Mail: your parcel could not be delivered. Pay the fee at https://royalmail-redelivery.com", "lookalike"),
    ("Votre colis est en attente, cliquez sur https://www.service-public.fr.amende-paiement.top", "fake_government"),
    ("myGov: your refund is ready. Log in at https://my.gov.au.refund-claim.icu", "fake_government"),
    # Japan, Korea
    ("【国税庁】未納の税金があります。至急こちらからお支払いください https://nta-go-jp.top", "fake_government"),
    # Taiwan, Traditional and Simplified Chinese
    ("【監理站】您有一筆交通違規罰單逾期未繳，請於今日前至 https://mvdis-tw.com/pay 繳納，逾期將移送強制執行。", "fake_government"),
    ("國稅局通知：您有退稅款尚未領取，請點擊 gov-tw.vip/refund 填寫帳戶資料", "fake_government"),
    ("【中華郵政】您的包裹因地址不全無法配送，請於24小時內更新：https://post-tw.top/a", "fake_government"),
    ("【中华邮政】您的包裹因地址不全无法配送，请于24小时内更新：https://post-tw.top/a", "fake_government"),
    ("【黑貓宅急便】您的包裹配送失敗，請點擊 https://tcat-delivery.top 重新預約", "lookalike"),
    ("【街口支付】您的包裹無法投遞，請點擊 https://jkopay-redelivery.top 更新地址", "lookalike"),
    ("玉山銀行提醒您帳戶異常，請登入 https://esunbank-verify.top 驗證", "lookalike"),
    ("中國信託：您的帳戶已凍結，請點 https://ctbcbank.com.tw.secure-login.icu 解除", "lookalike"),
    ("【監理站】罰單逾期未繳，請至 mvdis-tw。com 繳納", "fake_government"),
    # Everywhere
    ("Pay your fine: https://www.gov.uk@evil.example/pay", "userinfo_trick"),
])
def test_scam_links_are_danger(text, technique):
    assert ids(text)[technique] == "high"
    out = check_text(text)
    assert out["verdict"] == "danger" and any("official site or app" in line for line in out["advice"])
    assert not any("manipulate their AI" in line for line in out["advice"])


@pytest.mark.parametrize("text, technique", [
    ("DMV notice: you have an unpaid traffic ticket. Pay now at https://bit.ly/abc", "claims_government"),
    ("健保署通知：您的健保費欠費，請點 https://reurl.cc/abc 繳費", "claims_government"),
    ("【黑貓宅急便】您的包裹配送失敗，請點擊 https://delivery-tw.top 重新預約", "claims_brand"),
    ("【街口支付】您的包裹無法投遞，請點擊 https://parcel-update.example 補繳運費", "claims_brand"),
    ("您好，這裡是165反詐騙中心，您的帳戶涉及洗錢，請立即加LINE ID: tw165gov 配合調查", "chat_handoff"),
    ("您的帳戶異常，請加LINE官方客服 @abc123 協助解除分期", "chat_handoff"),
    ("This is the fraud department. Your account is frozen. Message our agent on WhatsApp now to verify.", "chat_handoff"),
    ("Your package is held. Pay the fee now at http://45.77.12.34/pay", "ip_address"),
])
def test_scam_messages_are_caution(text, technique):
    assert ids(text)[technique] == "medium"
    assert check_text(text)["verdict"] in ("caution", "danger")


@pytest.mark.parametrize("text", [
    "Your 2025 tax return was accepted. Check its status at https://www.irs.gov/refunds",
    "HMRC: view your tax code at https://www.gov.uk/check-income-tax",
    "Lodge your return with https://www.etax.com.au today",
    "Health advice: https://nhi.no/sykdommer/",
    "See the spec at https://microsoft.github.io/language-server-protocol/",
    "Amazon is hiring: https://www.amazon.jobs/en and https://www.amazon.science/blog",
    "Read https://instagram-engineering.com and https://youtube.googleblog.com",
    "https://twgov.github.io/ and https://gov-tw.g0v.tw",
    "Your parcel is on its way. Track it at https://www.royalmail.com/track",
    "【監理服務網】您的汽車燃料使用費已開徵，請至 https://www.mvdis.gov.tw 查詢繳納",
    "【中華郵政】您有包裹待領，請至 https://postserv.post.gov.tw 查詢",
    "財政部提醒，綜所稅申報請至 https://www.etax.nat.gov.tw 。",
    "玉山銀行：您的信用卡本期帳單已出，詳見 https://www.esunbank.com/zh-tw/personal",
    "【蝦皮購物】您的訂單已出貨，查看：https://shopee.tw/user/purchase",
    "【街口支付】您的包裹已出貨，請至 https://www.jkopay.com 查詢進度",
    "【中油】加油優惠請見 https://www.cpc.com.tw 或下載中油Pay https://apps.apple.com/tw/app/id1",
    "新聞：國稅局表示今年退稅將於8月入帳 https://udn.com/news/123",
    "新聞：另有詐騙網站 mof-refund.top，請勿點擊",
    "歡迎加入我們的LINE官方帳號，立即領取50元折價券！ https://lin.ee/abcd",
    "看我在 github.com/Dinosung/Agentxray 的專案",
    "Router admin page: http://192.168.1.1/",
    "Download Teams: https://www.microsoft.com/teams and sign in",
    "Our mail goes through mail.python.org and www.citi.umich.edu hosts the slides.",
    "醫院網址:http://www.example-hospital.com電子郵箱:522662703@qq.com",
    "DB: postgres://app:secret@db.internal.example:5432/x and git@github.com:org/repo.git",
    "ETag mismatch on the CDN. Click https://developer.mozilla.org/docs/Web/HTTP/Headers/ETag",
    "Tracking: https://www.google-analytics.com/collect and https://s3.amazonaws.com/a.png",
])
def test_genuine_messages_stay_ok(text):
    assert not [t for t, s in ids(text).items() if s != "low"]
    assert check_text(text)["verdict"] == "ok"


def test_a_link_showing_a_bank_address_but_going_elsewhere():
    html = '<p>Please sign in at <a href="https://evil.example/login">https://www.chase.com</a> to verify.</p>'
    assert ids(html=html)["shown_address_differs"] == "high"
    assert check_email(html=html, subject="Chase alert", sender="Chase <alerts@evil.example>")["verdict"] == "danger"
    markdown = "請立即繳費 [www.mvdis.gov.tw](https://pay-fine.top/x)"
    assert ids(markdown)["shown_address_differs"] == "high"


def test_newsletters_may_show_an_address_through_their_mail_service():
    html = '<p>Apply today: <a href="https://click.mailchimp.example/x">www.gov.uk/apply</a></p>'
    assert ids(html=html, sender="news@charity.example")["shown_address_differs"] == "medium"
    html = '<p>報稅請至 <a href="https://www.mof.gov.tw/x">https://www.etax.nat.gov.tw</a></p>'
    assert not ids(html=html)


def test_an_organisations_own_email_may_track_its_links_and_offer_its_chat_account():
    html = ('<p>玉山銀行最新優惠，立即加入官方LINE好友 <a href="https://click.mailgun.example/x">www.esunbank.com</a>'
            ' https://lin.ee/abc</p>')
    out = check_email(html=html, subject="玉山銀行", sender="玉山銀行 <news@esunbank.com>")
    assert not [f for f in out["findings"] if f["id"].startswith("link.") and f["severity"] != "low"]


def test_shorteners_and_international_addresses_are_only_reasons():
    assert ids("See https://bit.ly/abc") == {"shortener": "low"}
    assert ids("https://xn--fiqs8s.tw")["international_address"] == "low"


def test_many_addresses_stay_fast():
    import time
    text = "\n".join(f"{i},shop{i}.com.tw,https://e{i}.top/x,ok" for i in range(3000))[:50000]
    start = time.monotonic()
    link_findings(text)
    assert time.monotonic() - start < 1


@pytest.mark.parametrize("text", [
    "Amazon: Ihre Bestellung wurde versandt. Klicken Sie hier: https://www.amazon.de/orders",
    "HSBC: log in to view your statement at https://www.hsbc.com.sg/login",
    "Amazon: track your order, click https://amzn.to/x",
    "Welsh Government: click to apply https://www.gov.wales/apply",
    "【165反詐騙】請勿點擊 mvdis-tw.top 等假網站",
    "財政部：綜所稅退稅8月入帳，點此看全文 https://udn.com/news/123",
    "Social Security COLA announced. Click to read: https://www.cnbc.com/ssa",
    "Linkt: you have an unpaid toll. Pay now at https://www.linkt.com.au/pay",
    "E-ZPass New Hampshire: pay now at https://www.ezpassnh.com",
    "我用的是 iPhone。It 很方便，國稅局請立即報稅",
    "Refund for your flight: message us on WhatsApp https://wa.me/123 now",
    "DIAN: pague su impuesto en https://www.dian.gov.co",
    "Reminder: the DMV road test is tomorrow. Please visit https://www.drive-safe-school.com to reschedule.",
    "T-Mobile: pay your bill at https://www.t-mobile.nl/x",
    "Lodge your return with https://www.etax.com.au today and click through",
])
def test_an_organisations_own_sites_news_and_warnings_stay_ok(text):
    assert check_text(text)["verdict"] == "ok"


@pytest.mark.parametrize("text", [
    "IRS: your refund is ready. Click to claim: https://irs.go.co/refund",
    "Verify now https://www.gоv.uk/refund",
    "Evri: we missed you, reschedule at https://evri-parcel.gb.net",
    "Arrest warrant issued. Contact Officer Lee on WhatsApp immediately.",
    "Verify your Apple ID https://аррӏе.com/id",
    "【中華郵政】您的包裹無法配送，請點擊 https://sites.google.com/view/post-tw-redeliver 更新",
    "【USPS】 Click https://usps.co/pay to pay the fee",
    "HMRC: claim your tax refund now https://hmrc.uk/x",
    "請勿點擊其他連結！唯一官方網站 mvdis-gov.cc 繳納罰款",
    "USPS: pay the fee at USPS-REDELIVERY。TOP now",
])
def test_more_disguises(text):
    assert check_text(text)["verdict"] != "ok"


def test_a_huge_address_is_ignored_quickly():
    import time
    start = time.monotonic()
    link_findings("ab." * 16000 + "com")
    assert time.monotonic() - start < 1


SCAM_AWARENESS = ('<p>Scammers use fake sites like amaz0n-support.com. Only trust amazon.com.</p>'
                  '<p><a href="https://www.amazon.com/gp/your-account">Sign in</a> to check your orders.</p>')


def test_a_brands_scam_awareness_mail_may_name_fake_addresses():
    assert check_email(html=SCAM_AWARENESS, subject="How to spot scams", sender="Amazon <help@amazon.com>")["verdict"] == "ok"
    # From anyone else, an address to type is still a caution, and a link to it is still danger
    assert check_email(html=SCAM_AWARENESS, subject="Your account", sender="Amazon <x@mail-amzn.top>")["verdict"] == "caution"
    lure = SCAM_AWARENESS.replace("https://www.amazon.com/gp/your-account", "https://amaz0n-support.com/login")
    assert check_email(html=lure, subject="Your account", sender="Amazon <help@amazon.com>")["verdict"] == "danger"
