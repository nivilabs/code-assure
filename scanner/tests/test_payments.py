"""Payments pack: every rule has a true positive and the false positive it must not produce (CLAUDE.md rule 8)."""

from code_assure.engine import assess

from test_engine import _git_repo

STRIPE = "import stripe\n"


def _rules(tmp_path, files, name="app"):
    rep = assess(str(_git_repo(tmp_path / name, files)))
    return rep, {f.rule for f in rep.findings}


def _one(rep, rule):
    return next(f for f in rep.findings if f.rule == rule)


def test_not_applicable_without_a_payment_sdk(tmp_path):
    # a provider's name in strings or comments is not an integration
    rep, rules = _rules(tmp_path, {"app/x.py": "# we may add stripe later\nPROVIDERS = ['stripe', 'paypal']\n"})
    assert not any(r.startswith("S7.") for r in rules)
    assert "payments" not in {s["id"] for s in rep.to_json()["subscores"]}


def test_payments_score_and_pci_estimate(tmp_path):
    rep, rules = _rules(tmp_path, {"app/pay.py": STRIPE + "def ok():\n    return 1\n"})
    j = rep.to_json()
    pay = next(s for s in j["subscores"] if s["id"] == "payments")
    assert pay["applicable"] and "Stripe" in pay["explanation"]
    scope = _one(rep, "S7.pci_scope")
    assert scope.severity == "info" and "SAQ A" in scope.title
    assert any("QSA" in x for x in j["coverage"]["not_covered"])


def test_client_amount(tmp_path):
    bad = STRIPE + ("from flask import request\n\ndef pay():\n"
                    "    intent = stripe.PaymentIntent.create(amount=request.json['amount'], currency='usd')\n")
    good = STRIPE + ("from flask import request\nPRICES = {'pro': 1900}\n\ndef pay():\n"
                     "    plan = request.json['plan']\n"
                     "    intent = stripe.PaymentIntent.create(amount=PRICES[plan], currency='usd', idempotency_key=plan)\n")
    rep, rules = _rules(tmp_path, {"app/pay.py": bad})
    f = _one(rep, "S7.client_amount")
    assert f.severity == "medium" and f.proposed_severity == "high"  # verifier caps unproven High
    assert "S7.client_amount" not in _rules(tmp_path, {"app/pay.py": good}, "good")[1]


def test_client_amount_js(tmp_path):
    bad = ("import Stripe from 'stripe'\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY)\n"
           "app.post('/pay', async (req, res) => {\n"
           "  const pi = await stripe.paymentIntents.create({ amount: req.body.amount, currency: 'usd' })\n})\n")
    assert "S7.client_amount" in _rules(tmp_path, {"api/pay.ts": bad})[1]


def test_no_idempotency(tmp_path):
    bad = STRIPE + "def refund(pi):\n    stripe.Refund.create(payment_intent=pi)\n"
    good = STRIPE + "def refund(pi, order):\n    stripe.Refund.create(payment_intent=pi, idempotency_key=f'refund-{order}')\n"
    assert "S7.no_idempotency" in _rules(tmp_path, {"app/r.py": bad})[1]
    assert "S7.no_idempotency" not in _rules(tmp_path, {"app/r.py": good}, "good")[1]


def test_webhook_replay(tmp_path):
    bad = STRIPE + ("def hook(payload, sig, secret):\n    event = stripe.Webhook.construct_event(payload, sig, secret)\n"
                    "    if event['type'] == 'checkout.session.completed':\n        grant()\n")
    good = bad.replace("        grant()\n", "        if seen(event.id):\n            return\n        grant()\n")
    assert "S7.webhook_replay" in _rules(tmp_path, {"app/hook.py": bad})[1]
    assert "S7.webhook_replay" not in _rules(tmp_path, {"app/hook.py": good}, "good")[1]


def test_other_provider_webhook_unverified(tmp_path):
    bad = "import razorpay\n\ndef hook(body):\n    if body['event'] == 'payment.captured':\n        grant(body)\n"
    good = ("import razorpay\n\ndef hook(raw, headers, client, secret):\n"
            "    client.utility.verify_webhook_signature(raw, headers['X-Razorpay-Signature'], secret)\n"
            "    body = parse(raw)\n    if body['event'] == 'payment.captured':\n        grant(body)\n")
    rep, rules = _rules(tmp_path, {"app/hook.py": bad})
    assert "Razorpay" in _one(rep, "S7.webhook_unverified").title
    assert "S7.webhook_unverified" not in _rules(tmp_path, {"app/hook.py": good}, "good")[1]


def test_float_money(tmp_path):
    sql_bad = "CREATE TABLE orders (id serial, total_amount double precision, currency text);\n"
    sql_good = "CREATE TABLE orders (id serial, total_amount numeric(19,4), latitude double precision);\n"
    rep, rules = _rules(tmp_path, {"app/pay.py": STRIPE, "db/001.sql": sql_bad})
    f = _one(rep, "S7.float_money")
    assert f.proof == "proven" and f.location.file == "db/001.sql"
    assert "S7.float_money" not in _rules(tmp_path, {"app/pay.py": STRIPE, "db/001.sql": sql_good}, "good")[1]
    prisma = "model Order {\n  id Int @id\n  price Float\n}\n"
    assert "S7.float_money" in _rules(tmp_path, {"app/pay.py": STRIPE, "prisma/schema.prisma": prisma}, "p")[1]


def test_raw_card_data_means_saq_d(tmp_path):
    bad = STRIPE + ("from flask import request\n\ndef pay():\n    card_number = request.form['card_number']\n"
                    "    cvv = request.form['cvv']\n    return charge(card_number, cvv)\n")
    good = ("import { loadStripe } from '@stripe/stripe-js'\n"
            "// cardNumber and cvc are collected by the provider's PaymentElement iframe\n"
            "const el = elements.create('payment')\n")
    rep, rules = _rules(tmp_path, {"app/pay.py": bad})
    assert "S7.card_data" in rules and "SAQ D" in _one(rep, "S7.pci_scope").title
    rep, rules = _rules(tmp_path, {"web/pay.ts": good}, "good")
    assert "S7.card_data" not in rules and "SAQ A" in _one(rep, "S7.pci_scope").title


def test_secret_in_public_env(tmp_path):
    name = "NEXT_PUBLIC_" + "STRIPE_SECRET_KEY"  # a variable name only, never a value
    ok = "NEXT_PUBLIC_" + "STRIPE_PUBLISHABLE_KEY"
    rep, rules = _rules(tmp_path, {"web/pay.ts": "import Stripe from 'stripe'\n", ".env.example": f"{name}=\n"})
    f = _one(rep, "S7.secret_in_public_env")
    assert f.category == "secrets" and f.location.context is None
    assert "S7.secret_in_public_env" not in _rules(
        tmp_path, {"web/pay.ts": "import Stripe from 'stripe'\n", ".env.example": f"{ok}=\n"}, "good")[1]


def test_paid_on_redirect(tmp_path):
    bad = STRIPE + ("@app.get('/checkout/success')\ndef success(user):\n    user.is_paid = True\n    return 'thanks'\n")
    good = STRIPE + ("@app.get('/checkout/success')\ndef success(user, session_id):\n"
                     "    s = stripe.checkout.Session.retrieve(session_id)\n"
                     "    if s.payment_status == 'paid':\n        user.is_paid = True\n    return 'thanks'\n")
    rep, rules = _rules(tmp_path, {"app/pay.py": bad})
    assert _one(rep, "S7.paid_on_redirect").proof == "hypothesis"
    assert "S7.paid_on_redirect" not in _rules(tmp_path, {"app/pay.py": good}, "good")[1]


def test_tests_and_fixtures_are_not_scanned(tmp_path):
    bad = STRIPE + "def refund(pi):\n    stripe.Refund.create(payment_intent=pi)\n"
    assert not any(r.startswith("S7.") for r in _rules(tmp_path, {"tests/test_pay.py": bad})[1])
