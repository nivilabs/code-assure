"""Payments & money pack (class S7): how safely a product takes money.

Applies when the repository uses a payment provider SDK (Stripe, PayPal, Razorpay, Paddle, Braintree,
Adyen, Square, Lemon Squeezy, Mollie). L1 reads code, so it can PROVE a few facts (money is stored in a
float column) and flag likely flaws (amounts taken from the client, webhooks without signature checks,
no idempotency keys). Whether a forged event actually grants something is a runtime question, so those
stay LIKELY or HYPOTHESIS, and the verifier caps them at Medium until proven.

The PCI DSS scope estimate is evidence for a QSA or auditor, not an assessment.

Scanned files are data: matched with regexes, never imported or run. Literal words inside patterns are
written so the pattern text can't match itself (the engine scans its own source too).
"""

from __future__ import annotations

import re

from .model import HYPOTHESIS, LIKELY, PROVEN, Finding, Location
from .repo import Repo, line_of
from .rules import CODE_EXT, is_test, rule

PAYMENTS_PREFIX = ("S7.",)


def explanation(providers: list[str]) -> str:
    """The Payments focus score's explanation (engine and demo reports share it)."""
    return ("How safely the product takes money (" + ", ".join(providers) + "): webhook signatures and replays, "
            "server-side amounts, idempotency, money types, card data and PCI scope, secrets kept off the client.")

_IMP = r"""(?:\bfrom|\brequire\(|\bimport)\s*['"]"""  # JS/TS import or require of a package name
PROVIDERS = {  # imports only: a provider's name in a string or a comment is not a payment integration
    "Stripe": re.compile(r"""(?:^|\n)\s*(?:import\s+strip[e]\b|from\s+strip[e](?:\.\w+)*\s+import)|""" + _IMP
                         + r"""(?:strip[e]|@strip[e]/[\w-]+)['"]|package:flutter_strip[e]/"""),
    "PayPal": re.compile(_IMP + r"""(?:@paypa[l]/[\w-]+|paypal-rest-sd[k])['"]|import\s+paypalrestsd[k]|paypalcheckoutsd[k]"""),
    "Razorpay": re.compile(r"""import\s+razorpa[y]\b|""" + _IMP + r"""razorpa[y]['"]"""),
    "Paddle": re.compile(_IMP + r"""@paddl[e]/[\w-]+['"]|(?:import|from)\s+paddle_billin[g]"""),
    "Braintree": re.compile(r"""import\s+braintre[e]\b|""" + _IMP + r"""braintre[e](?:-web)?['"]"""),
    "Adyen": re.compile(_IMP + r"""@adye[n]/[\w-]+['"]|(?:import|from)\s+Adye[n]\b"""),
    "Square": re.compile(_IMP + r"""squar[e](?:up)?['"]|from\s+square\.client\s+import"""),
    "Lemon Squeezy": re.compile(_IMP + r"""@lemonsqueez[y]/[\w-]+['"]"""),
    "Mollie": re.compile(_IMP + r"""@mollie/api-clien[t]['"]|from\s+mollie\.api|import\s+mollie\b"""),
}

# Server-side calls that move money.
MONEY_CALL = re.compile(
    r"(?:PaymentIntent|Charge|Refund|Transfer|Payout|InvoiceItem|checkout\.Session)\.create\(|"
    r"(?:paymentIntents|charges|refunds|transfers|payouts|invoiceItems|checkout\.sessions)\.create\(|"
    r"\b(?:orders|payments|refunds)\.create\(|\.capture\(|\.refund\(")
CLIENT_SRC = r"(?:req(?:uest)?\.(?:body|query|params|json|form|args|data|get_json\(\))|body|payload|params|args|form|data)\b"
AMOUNT_FROM_CLIENT = re.compile(
    r"""['"]?(?:amount|unit_amount|unitAmount|price|total|value)['"]?\s*[:=]\s*(?:int\(|float\(|Number\(|parseInt\(|parseFloat\(|Math\.round\()?\s*"""
    + CLIENT_SRC + r"""\s*(?:\.get\(\s*|\[\s*|\.)['"]?(?:amount|unit_amount|unitAmount|price|total|value)""")
READS_REQUEST = re.compile(r"\brequest\.|\breq\.body|\breq\.query|request\.json\(|get_json\(|Request\b")
IDEMPOTENCY = re.compile(r"idempotency_?key|idempotencyKey|Idempotency-Key", re.I)

WEBHOOKS = [  # (provider, event names it handles, what verification looks like)
    ("PayPal", re.compile(r"PAYMENT\.CAPTURE\.COMPLETE[D]|CHECKOUT\.ORDER\.APPROVE[D]|BILLING\.SUBSCRIPTION\.ACTIVATE[D]"),
     re.compile(r"verify-webhook-signature|verifyWebhookSignature|verify_webhook_signature|paypal-transmission-sig", re.I)),
    ("Razorpay", re.compile(r"['\"](?:payment\.captured|order\.paid|subscription\.charged)['\"]"),
     re.compile(r"validateWebhookSignature|verify_webhook_signature|x-razorpay-signature", re.I)),
    ("Paddle", re.compile(r"['\"](?:transaction\.completed|subscription\.activated|subscription\.created)['\"]"),
     re.compile(r"paddle-signature|unmarshal|verify_?signature|Verifier\(", re.I)),
    ("Lemon Squeezy", re.compile(r"['\"](?:order_created|subscription_payment_success)['\"]"),
     re.compile(r"x-signature|createHmac|hmac\.new|compare_digest|timingSafeEqual", re.I)),
]
WEBHOOK_EVENTS = re.compile(r"checkout\.session\.complete[d]|invoice\.pai[d]|payment_intent\.succeede[d]|"
                            r"PAYMENT\.CAPTURE\.COMPLETE[D]|['\"](?:payment\.captured|order\.paid|transaction\.completed|"
                            r"order_created)['\"]")
DEDUP = re.compile(r"event\.id\b|event\[['\"]id['\"]\]|event_?id|eventId|webhook_?events?\b|processed_?events?|"
                   r"already_?(?:processed|handled)|idempot", re.I)

MONEY_NAME = r"\b(?:amount|price|balance|total|cost|fee|subtotal|refund|payout)\w*"
FLOAT_MONEY = [
    (".sql", re.compile(MONEY_NAME + r"\s+(?:float|double(?:\s+precision)?|real)\b", re.I)),
    (".prisma", re.compile(MONEY_NAME + r"\s+Float\b")),
    (".py", re.compile(MONEY_NAME + r"\s*(?::\s*\w+\s*)?=\s*(?:models\.FloatField|(?:db\.)?Column\(\s*(?:db\.)?Float\b|"
                       r"mapped_column\(\s*Float\b|fields\.Float\b)")),
]

PAN = re.compile(r"\b(?:card_?number|cardNumber|card_?no|ccnumber|cc_number|primary_account_number)\b", re.I)
CVV = re.compile(r"\b(?:cvv2?|cvc2?|card_?cvc|security_?code|card_?code)\b", re.I)
HOSTED_FIELDS = re.compile(r"CardElement|PaymentElement|CardField|elements\.create\(|hostedFields|HostedFields|"
                           r"checkout\.sessions\.create|checkout\.Session\.create|redirectToCheckout|PayPalButtons|"
                           r"drop-?in|dropin", re.I)
EXPOSED_PAYMENT_KEY = re.compile(
    r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_\w*?"
    r"(?:STRIP[E]|PAYPA[L]|RAZORPA[Y]|PADDL[E]|BRAINTRE[E]|ADYE[N]|SQUAR[E]|LEMO[N]|MOLLI[E])\w*?(?:SECRET|PRIVATE|_SK)\w*")
SUCCESS_ROUTE = re.compile(r"""['"`]/[\w/-]*succes[s]\b|def\s+\w*succes[s]\w*\s*\(|success_handler""", re.I)
GRANT = re.compile(r"""\b(?:is_?paid|paid|is_?premium|premium|is_?pro|plan|tier|credits|subscription_?status|isPaid|isPremium)"""
                   r"""['"]?\s*(?:=|:)\s*(?:True|true|['"](?:pro|premium|paid|active)['"]|\w+\s*\+)""")
PAYMENT_CHECKED = re.compile(r"payment_status|paymentStatus|\.retrieve\(|status\s*===?\s*['\"](?:paid|complete|succeeded)['\"]")

ENV_FILES = (".env.example", ".env.sample", ".env.template", ".env.local.example")


def _f(rule_id: str, title: str, sev: str, proof: str, rel: str, line: int | None, evidence: str, impact: str,
       fix: str, prompt: str, test: str, cwe: str, effort: float, basis: str, owasp: str = "A04:2021") -> Finding:
    return Finding(rule=rule_id, cls="S7", title=title, severity=sev, proof=proof, location=Location(rel, line),
                   evidence=evidence, impact=impact, fix=fix, agent_prompt=prompt, regression_test=test,
                   cwe=cwe, owasp=owasp, effort_days=effort, fingerprint_basis=basis)


def _code(repo: Repo):
    for rel, text in repo.texts(*CODE_EXT):
        if not is_test(rel):
            yield rel, text


def detect(repo: Repo) -> dict:
    found: dict[str, list[str]] = {}
    for rel, text in _code(repo):
        for name, pat in PROVIDERS.items():
            if pat.search(text):
                found.setdefault(name, []).append(rel)
    return {"applicable": bool(found), "providers": sorted(found), "files": sorted({f for v in found.values() for f in v})}


@rule
def payments_pack(repo: Repo) -> list[Finding]:
    det = detect(repo)
    if not det["applicable"]:
        return []
    out: list[Finding] = []
    raw_card_files: list[str] = []
    for rel, text in _code(repo):
        # Webhooks from providers other than Stripe (Stripe is covered by S7.webhook_unverified in rules.py).
        for provider, events, verify in WEBHOOKS:
            m = events.search(text)
            if m and not verify.search(text):
                out.append(_f("S7.webhook_unverified", f"{provider} webhook handled without signature verification ({rel.rsplit('/', 1)[-1]})",
                              "critical", LIKELY, rel, line_of(text, m.start()),
                              f"Handles {provider} payment events but never verifies the webhook signature.",
                              "Anyone can POST a forged 'payment completed' event and get paid features for free.",
                              f"Verify the {provider} webhook signature over the raw body before trusting the event; return 400 on failure.",
                              f"In {rel}, verify every {provider} webhook signature (provider SDK helper or HMAC with the webhook secret, "
                              "constant-time compare) over the raw request body before using the event.",
                              "Test: POST an event with a missing or wrong signature → 400 and no entitlement change.",
                              "CWE-345", 0.5, f"{rel}|{provider}", "A08:2021"))
        # Replays and duplicate deliveries: providers retry, so handlers must be idempotent.
        ev = WEBHOOK_EVENTS.search(text)
        if ev and not DEDUP.search(text):
            out.append(_f("S7.webhook_replay", f"Payment webhook doesn't record which events it already handled ({rel.rsplit('/', 1)[-1]})",
                          "medium", HYPOTHESIS, rel, line_of(text, ev.start()),
                          "Payment events are handled with no record of the event id.",
                          "Providers retry deliveries and attackers can replay valid ones: credits, orders or refunds may be granted twice.",
                          "Store each event id (unique constraint) and skip events you've already processed.",
                          f"In {rel}, make the webhook handler idempotent: insert the provider's event id into a table with a "
                          "unique constraint in the same transaction as the side effect, and return 200 without acting if it exists.",
                          "Test: deliver the same event twice → the side effect happens once.",
                          "CWE-294", 0.5, rel, "A08:2021"))
        # Server-side money movement.
        calls = list(MONEY_CALL.finditer(text))
        if calls and READS_REQUEST.search(text):
            for c in calls:
                window = text[c.start(): c.start() + 700]
                a = AMOUNT_FROM_CLIENT.search(window)
                if a:
                    out.append(_f("S7.client_amount", "Charge amount comes from the client request",
                                  "high", LIKELY, rel, line_of(text, c.start() + a.start()),
                                  f"`{a.group(0)[:80]}` inside a payment call in {rel}.",
                                  "A buyer can edit the request and pay 1 cent for anything, or refund more than they paid.",
                                  "Look the price up on the server (product/price id → your catalogue or the provider's Price object); "
                                  "never accept an amount from the browser.",
                                  f"In {rel}, stop reading the amount from the request. Accept a product or price id, look up the "
                                  "amount server-side, and validate quantity bounds.",
                                  "Test: send a tampered amount → the charge uses the catalogue price (or the request is rejected).",
                                  "CWE-602", 0.5, rel))
                    break
        if calls and not IDEMPOTENCY.search(text) and any(re.search(r"(?:strip[e]|paymentIntents|PaymentIntent|refund|payout|transfer)",
                                                                    text[c.start() - 40: c.end()], re.I) for c in calls):
            out.append(_f("S7.no_idempotency", "Payment calls without idempotency keys",
                          "medium", LIKELY, rel, line_of(text, calls[0].start()),
                          f"{len(calls)} money-moving call(s) in {rel}; no idempotency key anywhere in the file.",
                          "A retry after a timeout, a double click or a duplicated job charges or refunds twice.",
                          "Pass an idempotency key derived from your own order or request id on every create/refund call.",
                          f"In {rel}, pass idempotency_key / idempotencyKey (from the order id, not a random value per attempt) "
                          "on every payment, refund and transfer call.",
                          "Test: repeat the same create call with the same order id → one charge.",
                          "CWE-837", 0.25, rel))
        # Raw card data in your own code: PCI DSS SAQ D scope.
        p, v = PAN.search(text), CVV.search(text)
        if p and v and not HOSTED_FIELDS.search(text):
            raw_card_files.append(rel)
            out.append(_f("S7.card_data", "Your own code handles raw card numbers and security codes",
                          "high", LIKELY, rel, line_of(text, p.start()),
                          f"Card number and CVV fields in {rel}, without the provider's hosted fields.",
                          "Card data passing through your servers puts your whole system in PCI DSS SAQ D scope; a breach "
                          "exposes customers' cards.",
                          "Use the provider's hosted fields or checkout (Stripe Elements/Checkout, PayPal buttons, Braintree "
                          "Hosted Fields) so card data never touches your code.",
                          f"In {rel}, replace the raw card inputs with the provider's hosted fields and send only the "
                          "resulting token or payment method id to the server. Never log or store card numbers or CVV.",
                          "Test: the server API rejects requests that contain card_number or cvv fields.",
                          "CWE-311", 2.0, rel, "A02:2021"))
        # Paid status granted on the success redirect instead of a verified event.
        s = SUCCESS_ROUTE.search(text)
        if s:
            g = GRANT.search(text, s.start(), s.start() + 1500)
            if g and not PAYMENT_CHECKED.search(text, s.start(), s.start() + 1500) and not WEBHOOK_EVENTS.search(text):
                out.append(_f("S7.paid_on_redirect", "Access is granted on the payment success page",
                              "high", HYPOTHESIS, rel, line_of(text, g.start()),
                              f"`{g.group(0)[:60]}` in a success handler with no payment status check.",
                              "Anyone who opens the success URL directly gets the paid plan without paying.",
                              "Grant access from the verified webhook (or after retrieving the session and checking payment_status).",
                              f"In {rel}, don't grant entitlements on the success redirect. Grant them in the signed webhook "
                              "handler, or retrieve the checkout session server-side and require payment_status == 'paid'.",
                              "Test: open the success URL with a made-up session id → no plan change.",
                              "CWE-840", 0.5, rel))
    # Money in floats (provable from the schema).
    for suffix, pat in FLOAT_MONEY:
        for rel, text in repo.texts(suffix):
            if is_test(rel):
                continue
            m = pat.search(text)
            if m:
                out.append(_f("S7.float_money", "Money stored as a floating-point number",
                              "low", PROVEN, rel, line_of(text, m.start()), f"`{m.group(0)[:80]}` in {rel}.",
                              "Floats can't represent cents exactly: totals drift, reconciliation fails, and rounding can be abused.",
                              "Store money as integer minor units (cents) or DECIMAL/NUMERIC with fixed scale, plus a currency code.",
                              f"In {rel}, change money columns to integer minor units or DECIMAL(19,4) with a migration that "
                              "converts existing values, and update the code that reads them.",
                              "Test: 0.1 + 0.2 of a currency sums exactly to 0.3 through the stored model.",
                              "CWE-681", 0.5, rel))
    # Payment secrets in env vars that frameworks bundle into the browser.
    for rel, text in list(_code(repo)) + [(r, t) for r, t in repo.texts(*ENV_FILES)]:
        m = EXPOSED_PAYMENT_KEY.search(text)
        if m:
            out.append(_f("S7.secret_in_public_env", f"Payment secret in a browser-exposed variable (`{m.group(0)[:60]}`)",
                          "high", LIKELY, rel, line_of(text, m.start()),
                          f"`{m.group(0)[:60]}` in {rel}: variables with this prefix are bundled into the client.",
                          "The secret key ships to every visitor's browser: anyone can issue refunds, read customers or create charges.",
                          "Keep payment secret keys server-only (no public prefix); rotate the key if it was ever deployed.",
                          f"Rename the variable in {rel} to a server-only name, use it only in server code, and rotate the key at "
                          "the provider if this was deployed.",
                          "Test: the built client bundle contains no secret-key variable names or sk_ prefixes.",
                          "CWE-200", 0.25, rel, "A05:2021"))
    # PCI DSS scope estimate: information for the QSA, no points.
    saq = "SAQ D (your code handles card data)" if raw_card_files else "SAQ A likely (hosted checkout or provider fields)"
    out.append(_f("S7.pci_scope", f"Estimated PCI DSS scope: {saq}", "info", LIKELY, det["files"][0], None,
                  f"Payment providers: {', '.join(det['providers'])}. "
                  + (f"Raw card fields in: {', '.join(raw_card_files[:5])}." if raw_card_files else
                     "No raw card fields found in the code."),
                  "Your PCI DSS self-assessment questionnaire depends on whether card data touches your systems.",
                  "Confirm the SAQ type with your acquirer or QSA; keep card data out of your code to stay at SAQ A.",
                  "Summarise for the user where card data could flow and which SAQ applies; don't change code for this item.",
                  "None: this is evidence for the assessor, not a defect.", "CWE-311", 0.0, "pci", "A04:2021"))
    return out
