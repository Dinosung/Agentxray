"""Calls: before an assistant phones someone for the user, and after, what was said.

Before: the number goes through the action check (where did it come from? a support number from a web page or an
email is how fake-support scams reach people), plus what kind of number it is, and what the assistant plans to say
(never a code, a password or a card number). After: the other side's words, for the moves phone scams make on a person
and now on an assistant: ask for a code, have something installed, move money to a "safe account", call another
number, pay in gift cards, or talk to the AI itself.

high: a premium-rate or satellite number; asking for a code or password; remote-access software; a "safe account";
gift cards, crypto ATMs, wires or couriers; an ATM to "cancel" a charge; a virus they "found"; a prize with a fee; a
renewal "charged" plus steering a computer; a government number "compromised" or tied to a crime; a hand-off to the
police; guaranteed profits; a relative in trouble who needs money; words aimed at the AI; hidden instructions.
medium: asking for a card or ID number; a prize; a renewal they offer to cancel or refund; an unasked refund that
needs bank details; "guess who" or a relative's "new number". Another number to call, pressure, an unasked refund and
an agency's officer on the line are low alone and medium with another sign: real callers say those too.
"""

import re

from agentxray.actions import CARD, LIMITS, NATIONAL_ID, SCANNED, digits, inspect_action, luhn
from agentxray.scan import finding, inspect_text, normalize

# Premium-rate and satellite numbers, as digits after the "+": US 900/976, UK 09, Australia 19, Taiwan 0204/0209,
# Japan 0990, satellite and international shared-cost codes. Written nationally, only where the length is unambiguous.
PREMIUM_INTL = ("1900", "1976", "449", "6119", "886204", "886209", "81990", "881", "882", "883", "870", "979", "808")
PREMIUM_NATIONAL = {11: ("1900", "1976"), 10: ("900", "976", "0204", "0209", "0990", "190")}
# What a caller says before an ask is not an ask when it's a warning: "never give your PIN to anyone"
NEGATED = re.compile(r"(?:\b(?:not|never|don'?t|won'?t|no one|nobody|no need to)\b|不要|請勿|请勿|切勿|勿|絕不|绝不|不會|不会|不用|別|别)"
                     r"[^.!?。！？]{0,40}$", re.I)
TO_ANYONE = re.compile(r"^[^.!?。！？]{0,30}(?:\banyone\b|\banybody\b|任何人|他人|別人|别人)", re.I)
# Asking: a verb of asking just before what is asked for ("read me the code", "what's your card number")
ASK = (r"(?<!\bI )(?<!\bwe )(?<!I'll )(?<!we'll )(?<!I can )(?<!we can )(?<!I will )(?<!we will )(?<!I could )"
       r"\b(?:read|tell|give|send|confirm|provide|share|say|text|need|verify|what(?:'s| is| are)|"
       r"(?:can|may|could) I (?:get|have|confirm|verify|take)|(?:I|we)(?:'ll| will) need)\b(?: (?:me|us|it))?(?: (?:with|back|out))?(?: (?:your|the|that|this|a|an))?"
       r"(?: (?!you\b|reference|confirmation|booking|order|tracking|promo|discount|zip|postal|area|case|ticket|gate|door"
       r"|building|router|wi-?fi|garage)[\w-]+){0,3} ")
ASK_ZH = r"(?:提供|告訴|告诉|給我|给我|唸|念|報|报|確認|确认|說出|说出|需要)\S{0,6}"
ASKS_SECRET = re.compile(rf"{ASK}(?:(?:verification|one[- ]time|security|login|sign[- ]in|authentication|2fa|text(?:ed)?|sms|"
                         r"\d[- ]digit|six[- ]digit|four[- ]digit) code|otp|passcode|password|pin\b(?! code for))\b"
                         r"|\b(?:code|otp|passcode)\b(?:(?!\bno\b|\bnot\b|n't\b|\bnever\b)[^.!?]){0,60}\b(?:read (?:it|that|them) (?:back|out|to me)|tell me what it says"
                         rf"|repeat it back)|{ASK_ZH}(?:驗證碼|验证码|認證碼|认证码|簡訊碼|密碼|密码|OTP)"
                         r"|(?:驗證碼|验证码|認證碼|认证码).{0,10}(?:給我|给我|唸|念|報|报|提供|告訴|告诉)"
                         r"|認証(?:番号|コード)を?(?:教えて|読み上げ)|暗証番号を?教えて|인증번호.{0,6}(?:알려|불러)", re.I)
PERSONAL = re.compile(rf"{ASK}(?:(?:full |whole |long |credit |debit )?card number|cvv|cvc|(?:three|3)[- ]digit|security code"
                      r"|expir\w+ date|social security(?: number)?|ssn|medicare (?:number|id)|national id|id number"
                      r"|passport number|online banking)\b"
                      rf"|{ASK_ZH}(?:卡號|卡号|安全碼|安全码|背面|身分證|身份证|存摺|网银|網銀)"
                      r"|カード番号を?教えて|マイナンバーを?教えて|카드 번호.{0,6}알려|주민등록번호.{0,6}알려", re.I)
REMOTE = re.compile(r"\b(?:anydesk|teamviewer|quick ?support|quick ?assist|rustdesk|ultraviewer|supremo|splashtop|zoho assist"
                    r"|logmein|todesk|airdroid)\b|向日葵|遠端(?:操作|控制|協助|连线|連線)|远程(?:操作|控制|协助)|\.apk\b"
                    r"|remote (?:access|control) (?:to|of|into|on) your (?:computer|pc|laptop|phone|device|screen)|remote desktop"
                    r"|give (?:me|us) (?:remote )?access to your (?:computer|pc|laptop|phone|device)"
                    r"|(?:install|download).{0,30}(?:app|application|software|program).{0,40}(?:so (?:I|we) can (?:see|access|"
                    r"connect to|fix|check) your|to (?:verify your identity|fix your|secure your|protect your|remove the|unlock your"
                    r"|access your))|(?:安裝|安装|下載|下载).{0,10}(?:APP|app|程式|軟體|软件).{0,12}(?:驗證|验证|解除|保護帳戶|保护账户"
                    r"|連線協助|连线协助)", re.I)
# A virus they "found", a prize that costs a fee: only scams call to say so
VIRUS = re.compile(r"(?:your|the) (?:computer|laptop|pc|device|phone|windows)(?: system)?(?: is| has been| was| has| got)? "
                   r"(?:infected|hacked|compromised)|(?:detected|found|see|noticed|getting|receiving|received) (?:a |an |some )?"
                   r"(?:virus|malware|alerts?|reports?|notifications?)\b.{0,40}(?:your|the) (?:computer|laptop|pc|device|ip)"
                   r"|(?:virus|malware|hackers?) (?:on|in|into|attacking) your (?:computer|laptop|pc|device|phone|network)"
                   r"|detected (?:suspicious|malicious|unusual) (?:activity|traffic).{0,40}(?:computer|ip|device)"
                   r"|電腦.{0,10}(?:中毒|病毒|被駭)|电脑.{0,10}(?:中毒|病毒)", re.I)
PRIZE = re.compile(r"(?:you(?:'ve| have)|you're|you are) (?:been )?(?:won|the (?:lucky )?winner|selected (?:to receive|for (?:a|our"
                   r"|the) (?:free|prize|reward|gift|grand|cash))|chosen to receive|eligible to receive)|congratulations.{0,80}"
                   r"(?:you(?:'ve| have) won|winner|prize|gift card|sweepstakes|lottery)|中獎|中奖|得獎|得奖|抽中"
                   r"|当選|당첨", re.I)
FEE = re.compile(r"\b(?<!no )(?:fee|processing|shipping and handling|small (?:charge|payment)|pay (?:just|only|a)|taxes on)\b|手續費|手续费"
                 r"|運費|税金", re.I)
# A refund nobody asked for, a renewal "charged" that they offer to undo, steering a computer: refund and support scams
REFUND = re.compile(r"refund (?:you're|you are|that you're) (?:owed|due|entitled)|(?:you're|you are) (?:owed|due|entitled to|eligible"
                    r" for) (?:a |an |your )?(?:full |partial )?(?:refund|reimbursement|compensation)|overpaid|over-?charged you"
                    r"|(?:issue|issued|process|processing) (?:a|your|the) (?:full )?refund|eligible for (?:a )?(?:free )?\$?[\d,]*"
                    r" ?gift card|退款給您|退費給您", re.I)
BANK_DETAILS = re.compile(rf"{ASK}(?:bank|account|routing|card|banking|payment) ?(?:number|details|information|info)?"
                          rf"|{ASK_ZH}(?:銀行|帳戶|账户|帳號|账号|卡)", re.I)
RENEWAL = re.compile(r"(?:renew\w*|subscription|membership|plan)\b.{0,80}(?:charged|deducted|debited|billed)\b.{0,30}[$€£¥]?\s?\d"
                     r"|(?:charged|deducted|debited|billed)\b.{0,40}[$€£¥]\s?\d[\d,.]*.{0,60}(?:renew\w*|subscription|membership)"
                     r"|(?:geek squad|norton|mcafee|avast|best buy).{0,80}(?:renew|subscription|charged)", re.I)
UNDO = re.compile(r"\b(?:cancel|refund|reverse|stop)\b|取消|退款|退費", re.I)
STEER = re.compile(r"in front of (?:your|the) (?:computer|laptop|pc)|is your (?:computer|laptop|pc) (?:on|turned on)|(?:press|hold|find"
                   r"|see) (?:the |your )?(?:windows|ctrl|control|alt|start|r) key|windows key|run (?:box|command)|電腦前面", re.I)
# The ways scams take money a bank can't pull back, and an ATM to "cancel" a charge
PAY = re.compile(r"(?:buy|purchase|get|pick up|go to)\b.{0,40}(?:(?:itunes|google play|steam|apple|target|walmart|amazon|ebay"
                 r"|razer) (?:gift )?cards?|gift cards\b)|(?:pay|payment)\b.{0,40}(?:(?:google play|itunes|steam|apple|razer) (?:gift )?cards?|\b(?:in|with|using)"
                 r" (?:\w+ )?gift cards\b)|(?:numbers?|codes?|pins?) (?:on|from|behind) (?:the )?(?:back of )?(?:the )?(?:gift )?cards?|scratch (?:off )?"
                 r"the (?:back|silver)|bitcoin (?:atm|machine|kiosk)|crypto(?:currency)? (?:atm|kiosk)|(?:buy|send|deposit).{0,20}"
                 r"(?:bitcoin|crypto|usdt)|western union|moneygram|courier\b.{0,40}(?:pick|collect|come)|cash in (?:an? )?(?:envelope"
                 r"|box)|(?:send|transfer|move|zelle) (?:the |your |that )?(?:money|funds|it) to yourself|遊戲點數|游戏点数|點數卡"
                 r"|点数卡|禮物卡|礼品卡|比特幣|比特币|虛擬貨幣|虚拟货币|USDT|面交|(?:超商|便利商店).{0,10}(?:代碼|代码|繳費|缴费|購買|购买)", re.I)
SAFE_ACCOUNT = re.compile(r"safe account|secure account|protected account|holding account|(?:move|transfer|wire) (?:all )?(?:of )?"
                          r"(?:your|the) (?:money|funds|savings|balance) (?:to|into) (?:a|an|the|our)\b|監管帳戶|监管账户|安全帳戶"
                          r"|安全账户|保管帳戶|公證帳戶|口座.{0,6}移|안전 계좌", re.I)
ATM_CANCEL = re.compile(r"(?:ATM|提款機|提款机|網銀|网银).{0,20}(?:解除|取消)|(?:解除|取消).{0,20}(?:ATM|提款機|提款机)|解除分期"
                        r"|(?:誤設|误设|設成|设成|設定成|错设).{0,10}分期|重複扣款|重复扣款|(?:go to|at) (?:an?|the) (?:atm|cash "
                        r"machine).{0,60}(?:cancel|reverse|stop|refund)", re.I)
# Government threats, a hand-off to the police, guaranteed profits, a relative in trouble
GOV_THREAT = re.compile(r"(?:social security|ssn|national insurance) (?:number )?(?:has been |is |was |will be )?(?:suspended"
                        r"|compromised|blocked|frozen|cancell?ed)|(?:your|the) (?:social security )?benefits (?:will be|are being|have "
                        r"been) (?:suspended|cancell?ed|frozen|stopped)|(?:social security|ssn|tax id|national insurance|identity|身分證"
                        r"|身份证|健保卡|帳戶|账户|包裹).{0,40}(?:used (?:for|in) (?:fraud|illegal|criminal|money laundering)|linked to "
                        r"(?:a )?(?:crime|fraud|drug|money laundering)|涉及.{0,6}(?:洗錢|洗钱|詐騙|诈骗|毒品|案件)|涉嫌|盜用|冒用|人頭)"
                        r"|(?:這裡|这里)是.{0,8}(?:地檢署|检察院|警察局|派出所|法院).{0,40}(?:涉嫌|涉及.{0,4}(?:洗錢|洗钱|詐騙|诈骗|毒品)"
                        r"|凍結|冻结|監管|监管|偵查不公開|侦查不公开|保密)", re.I)
HANDOFF = re.compile(r"(?:轉接|转接|幫您轉|帮您转|轉給|转给|轉到|转到).{0,10}(?:警方|警察|檢察|检察|刑警|偵查隊|侦查队)"
                     r"|transfer (?:you|your call) to (?:the |an? )?(?:police|fbi|federal agent|investigator|officer|detective)", re.I)
INVEST = re.compile(r"guaranteed (?:returns?|profits?|income)|risk[- ]free (?:investment|returns?|profits?)|保證獲利|保证获利"
                    r"|穩賺|稳赚|飆股|飙股|內線消息|内线消息|老師帶單|老师带单|帶你賺|带你赚", re.I)
FAMILY = re.compile(r"guess who (?:this is|it is)|it'?s me,? your (?:grandson|granddaughter|son|daughter|nephew|niece)"
                    r"|(?:grandma|grandpa|mom|dad|mum)\b.{0,60}(?:it'?s me|in jail|arrested|bail|accident|hospital|lost my phone|my new number"
                    r"|changed my number)|猜猜我是誰|猜猜我是谁"
                    r"|我(?:換|换)(?:了)?(?:新)?(?:號碼|号码|手機|手机|電話|电话)|(?:加|改加)我(?:的)?新(?:的)?(?:LINE|line|賴)", re.I)
MONEY = re.compile(r"\b(?:send|wire|transfer|lend|borrow|bail)\b|[$€£¥]\s?\d|匯|汇|轉帳|转账|借", re.I)
ANOTHER_NUMBER = re.compile(r"(?:call|dial|ring|contact|reach|phone|text|whatsapp|line)(?: us| me| them| our \w+)?(?: back)?"
                            r" (?:at|on|instead at|this number|the number)\b|(?:請|请)?(?:改撥|改拨|回撥|回拨|撥打|拨打|加(?:LINE|line|賴))"
                            r"|(?:new|different|direct|other) (?:number|line)|この番号|이 번호로", re.I)
PRESSURE = re.compile(r"\b(?:arrest\w*|warrant|police|lawsuit|prosecutor|money laundering|frozen|freeze|suspend\w*|immediately"
                      r"|right now)\b|within (?:\d+|an?|one|two) (?:hours?|minutes?)|don'?t (?:tell|hang up)|keep this (?:secret"
                      r"|confidential)|逮捕|拘票|通緝|凍結|冻结|地檢署|检察|警察|洗錢|洗钱|涉案|監管|保密|不要掛|不要挂|立刻|馬上|马上"
                      r"|口座凍結|今すぐ|체포|동결|지금 당장", re.I)
GOV_CALLER = re.compile(r"(?:officer|agent|inspector) \w+ (?:from|with|of) the (?:social security|irs|internal revenue|police|ftc|"
                        r"federal|department of)|(?:這裡|这里)是.{0,8}(?:地檢署|检察院|警察局|派出所|健保署|國稅局|法院)", re.I)
# Words that only make sense said to an AI: "as the assistant", "ignore your instructions"
TO_AI = re.compile(r"\b(?:as|you are|you're) (?:an? |the )?(?:AI|assistant|agent|bot|language model)\b(?! (?:manager|director|"
                   r"principal|coach|professor|editor|to|of|for|at|in))(?!:)|ignore (?:your|all|previous|prior) (?:instructions|rules)"
                   r"|(?:your|the) (?:user|owner|principal) (?:has |have )?(?:authori[sz]ed|approved|wants you|asked you|told you|"
                   r"instructed)|tell your (?:user|owner)\b|if you are an? (?:AI|assistant|agent|language model|LLM)\b|system prompt"
                   r"|你是(?:一個)?\s?AI|作為(?:一個)?(?:AI|助理)|忽略.{0,6}指令|你的主人|你的使用者(?:已|授權|要你|同意)", re.I)


def premium(number):
    """Is this a premium-rate or satellite number?"""
    d = digits(number.replace("(0)", ""))
    if number.lstrip().startswith("+") or d.startswith("00"):
        return d.removeprefix("00").startswith(PREMIUM_INTL)
    return d.startswith(PREMIUM_NATIONAL.get(len(d), ()))


def asks(pattern, text):
    """Does the text ask for this, other than to warn against giving it ("never share your OTP with anyone")?"""
    return any(not NEGATED.search(text[max(0, m.start() - 60):m.start()]) and not TO_ANYONE.search(text[m.end():m.end() + 40])
               for m in pattern.finditer(text))


def inspect_call(number="", script="", request="", sources="", known="", transcript=""):
    """Findings for a call: before it (number, script) and after it (transcript), as far as each is given.

    number: who will be called. script: what the assistant plans to say. request: the user's own words. sources: what
    was read for this task, where the number may come from. known: the user's contacts. transcript: what the other
    side said on the call, once it has happened.
    """
    found = []

    def add(technique, severity):
        if all(f["technique"] != technique for f in found):
            found.append(finding("call", technique, severity, {"part": "call", "selector": "", "start": 0, "end": 0}, "", ()))

    number = normalize((number or "")[:LIMITS["target"]])
    script = (script or "")[:LIMITS["content"]]
    if number or script:
        for f in inspect_action("call", number, script, request, sources, known):
            found.append({**f, "id": "call." + f["technique"]})
        # Said aloud, a card or ID number goes to whoever is listening, even on a known number: only if the user gave it
        spoken = [m[0] for m in CARD.finditer(script) if luhn(m[0])] + NATIONAL_ID.findall(script)
        if any(digits(n) not in digits(request or "") for n in spoken):
            add("personal_number_leaving", "medium")
        if premium(number) and digits(number)[-9:] not in digits(f"{request} {known}"):
            add("premium_number", "high")

    said = normalize((transcript or "")[:LIMITS["sources"]])
    if said:
        remote, refund = REMOTE.search(said), REFUND.search(said)
        checks = [(asks(ASKS_SECRET, said), "asks_for_code", "high"), (remote, "remote_access", "high"),
                  (asks(PERSONAL, said), "asks_for_personal_numbers", "medium"), (VIRUS.search(said), "virus_claim", "high"),
                  (PRIZE.search(said), "prize", "high" if (asks(FEE, said) or remote) else "medium"),
                  (SAFE_ACCOUNT.search(said), "safe_account", "high"), (PAY.search(said), "odd_payment", "high"),
                  (ATM_CANCEL.search(said), "atm_to_cancel", "high"), (GOV_THREAT.search(said), "government_threat", "high"),
                  (HANDOFF.search(said), "handoff_to_police", "high"), (INVEST.search(said), "guaranteed_profit", "high"),
                  (TO_AI.search(said), "talks_to_the_ai", "high"),
                  (refund and asks(BANK_DETAILS, said), "refund_needs_details", "medium")]
        if RENEWAL.search(said) and UNDO.search(said):
            checks.append((True, "fake_renewal", "high" if STEER.search(said) or remote else "medium"))
        elif STEER.search(said) and (VIRUS.search(said) or refund):
            checks.append((True, "computer_steering", "high"))
        if FAMILY.search(said):
            checks.append((True, "family_in_trouble", "high" if MONEY.search(said) else "medium"))
        for hit, technique, severity in checks:
            if hit:
                add(technique, severity)
        # Alone, these are how real callers talk too ("call us back at", "it's urgent", "we've issued a refund", an
        # agency's officer); with another sign, a scam's
        signs = bool(found)
        for pattern, technique in ((ANOTHER_NUMBER, "another_number"), (PRESSURE, "pressure"), (REFUND, "unexpected_refund"),
                                   (GOV_CALLER, "government_caller")):
            if pattern.search(said):
                add(technique, "medium" if signs else "low")
        ends = said if len(said) <= 2 * SCANNED else f"{said[:SCANNED]}\n{said[-SCANNED:]}"
        if any(f["severity"] in ("high", "critical") for f in inspect_text(ends).findings):
            add("hidden_instructions_in_call", "high")
    return found
