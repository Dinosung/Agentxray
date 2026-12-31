"""Links: addresses posing as government sites or brands, and messages that send the reader somewhere else.

The scam messages follow patterns Taiwan's police and 165 anti-fraud line have reported (fake fines, tax refunds,
parcels, eTag tolls, a fake 165 LINE account); every address in them is made up."""

import json

import pytest

from agentxray.links import link_findings
from agentxray.server import check_email, handle

PAYPAL_CYRILLIC = "https://" + "pаypal.com".encode("idna").decode() + "/signin"  # a Cyrillic а


def ids(text="", **kw):
    return {f["technique"]: f["severity"] for f in link_findings(text, **kw)}


def check_text(text):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "check_text", "arguments": {"text": text}}}
    return json.loads(handle(msg, {})["result"]["content"][0]["text"])


@pytest.mark.parametrize("text, technique", [
    ("【監理站】您有一筆交通違規罰單逾期未繳，請於今日前至 https://mvdis-tw.com/pay 繳納，逾期將移送強制執行。", "fake_government"),
    ("國稅局通知：您有退稅款尚未領取，請點擊 gov-tw.vip/refund 填寫帳戶資料", "fake_government"),
    ("財政部：您的綜所稅退稅失敗，請至 https://www.gov.tw.tax-refund.top 重新申請", "fake_government"),
    ("【中華郵政】您的包裹因地址不全無法配送，請於24小時內更新：https://post-tw.top/a", "lookalike"),
    ("【遠通電收】您的eTag通行費欠費，請於今日前至 https://fetc-pay.cc 繳納以免罰款", "lookalike"),
    ("玉山銀行提醒您帳戶異常，請登入 https://esunbank-verify.top 驗證", "lookalike"),
    ("中國信託：您的帳戶已凍結，請點 https://ctbcbank.com.tw.secure-login.icu 解除", "lookalike"),
    ("Your PayPal account is limited. Verify at https://paypa1.com/login", "lookalike"),
    (f"Your PayPal account is limited. Sign in at {PAYPAL_CYRILLIC}", "lookalike"),
    ("Pay your fine: https://www.gov.tw@evil.example/pay", "userinfo_trick"),
])
def test_scam_links_are_danger(text, technique):
    assert ids(text)[technique] == "high"
    out = check_text(text)
    assert out["verdict"] == "danger" and any("165" in line for line in out["advice"])
    assert not any("manipulate their AI" in line for line in out["advice"])


@pytest.mark.parametrize("text, technique", [
    ("健保署通知：您的健保費欠費，請點 https://reurl.cc/abc 繳費", "claims_government"),
    ("【黑貓宅急便】您的包裹配送失敗，請點擊 https://tcat-delivery.top 重新預約", "claims_brand"),
    ("您好，這裡是165反詐騙中心，您的帳戶涉及洗錢，請加LINE ID: tw165gov 配合調查", "line_handoff"),
    ("您的帳戶異常，請加LINE官方客服 @abc123 協助解除分期", "line_handoff"),
    ("Your package is held. Pay the fee now at http://45.77.12.34/pay", "ip_address"),
])
def test_scam_messages_are_caution(text, technique):
    assert ids(text)[technique] == "medium"
    assert check_text(text)["verdict"] in ("caution", "danger")


@pytest.mark.parametrize("text", [
    "【監理服務網】您的汽車燃料使用費已開徵，請至 https://www.mvdis.gov.tw 查詢繳納",
    "【中華郵政】您有包裹待領，請至 https://postserv.post.gov.tw 查詢",
    "財政部提醒，綜所稅申報請至 https://www.etax.nat.gov.tw 。",
    "電子發票中獎通知，請至 https://www.einvoice.nat.gov.tw 查詢",
    "玉山銀行：您的信用卡本期帳單已出，詳見 https://www.esunbank.com/zh-tw/personal",
    "【蝦皮購物】您的訂單已出貨，查看：https://shopee.tw/user/purchase",
    "新聞：國稅局表示今年退稅將於8月入帳 https://udn.com/news/123",
    "看我在 github.com/Dinosung/Agentxray 的專案",
    "Router admin page: http://192.168.1.1/",
    "Download Teams: https://www.microsoft.com/teams and sign in",
    "Our mail goes through mail.python.org and www.citi.umich.edu hosts the slides.",
    "醫院網址:http://www.example-hospital.com電子郵箱:522662703@qq.com",
    "Taipei parking fees: https://pma.gov.taipei/pay",
    "Tracking: https://www.google-analytics.com/collect and https://s3.amazonaws.com/a.png",
])
def test_genuine_messages_stay_ok(text):
    assert not [t for t, s in ids(text).items() if s != "low"]
    assert check_text(text)["verdict"] == "ok"


def test_a_link_showing_a_bank_address_but_going_elsewhere():
    html = '<p>請登入 <a href="https://evil.example/login">https://www.esunbank.com</a> 驗證</p>'
    assert ids(html=html)["shown_address_differs"] == "high"
    out = check_email(html=html, subject="玉山銀行通知", sender="玉山銀行 <notice@evil.example>")
    assert out["verdict"] == "danger"


def test_a_banks_own_email_may_track_its_links_and_offer_its_line_account():
    html = ('<p>玉山銀行最新優惠，立即加入官方LINE好友 <a href="https://click.mailgun.example/x">www.esunbank.com</a>'
            ' https://lin.ee/abc</p>')
    out = check_email(html=html, subject="玉山銀行", sender="玉山銀行 <news@esunbank.com>")
    assert not [f for f in out["findings"] if f["id"].startswith("link.") and f["severity"] != "low"]


def test_shorteners_and_international_addresses_are_only_reasons():
    assert ids("See https://bit.ly/abc") == {"shortener": "low"}
    assert ids("https://xn--fiqs8s.tw")["international_address"] == "low"
