"""Money as whole numbers of a currency's smallest unit (0.84.0).

``Money(4999, "usd")`` is 49.99 dollars, ``Money(499, "jpy")`` is 499 yen and ``Money(1234, "kwd")`` is 1.234 dinars.
A float is refused everywhere: 0.1 + 0.2 is not 0.3, and an amount that is off by one cent is a mistake Verfy would
have made itself. Two currencies are never added or compared.

    Money.major("49.99", "USD")     from decimal text, the way Shopify sends it
    Money.stripe(4999, "usd")       from Stripe's ``amount``
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

#: currencies without decimals (ISO 4217; MGA as Stripe counts it)
ZERO = frozenset("bif clp djf gnf isk jpy kmf krw mga pyg rwf ugx vnd vuv xaf xof xpf".split())
#: currencies with three
THREE = frozenset("bhd iqd jod kwd lyd omr tnd".split())
#: no decimals, but Stripe wants them written with two, always 00 (docs.stripe.com/currencies, special cases)
STRIPE_PADDED = frozenset({"isk", "ugx"})
#: JavaScript's largest exact integer: a larger amount could be read differently by another checker
MAX_MINOR = 2**53 - 1


class MoneyError(ValueError):
    """An amount that cannot be read exactly."""


def currency_code(currency: object) -> str:
    """The three-letter code in lower case, or MoneyError."""
    if not isinstance(currency, str) or len(currency.strip()) != 3 or not currency.strip().isascii() or not currency.strip().isalpha():
        raise MoneyError("a currency is a three-letter code such as USD")
    return currency.strip().lower()


def exponent(currency: str) -> int:
    """How many decimals the currency has."""
    c = currency.lower()
    return 0 if c in ZERO else 3 if c in THREE else 2


@dataclass(frozen=True)
class Money:
    minor: int
    currency: str

    def __post_init__(self) -> None:
        if isinstance(self.minor, bool) or not isinstance(self.minor, int):
            raise MoneyError("an amount is a whole number of the currency's smallest unit, never a float")
        if abs(self.minor) > MAX_MINOR:
            raise MoneyError("the amount is too large")
        if self.currency != currency_code(self.currency):
            raise MoneyError("the currency is a three-letter lowercase code")

    @classmethod
    def major(cls, text: str, currency: str) -> "Money":
        """From a decimal text such as "49.99"; more decimals than the currency has is an error."""
        c = currency_code(currency)
        if not isinstance(text, str):
            raise MoneyError("a decimal amount is read from text, never from a float")
        try:
            value = Decimal(text)
        except InvalidOperation:
            raise MoneyError(f"not an amount: {text!r}") from None
        if not value.is_finite() or len(text) > 40:
            raise MoneyError(f"not an amount: {text[:40]!r}")
        scaled = value * (10 ** exponent(c))
        if scaled != scaled.to_integral_value():
            raise MoneyError(f"{text} has more decimals than {c.upper()}")
        return cls(int(scaled), c)

    @classmethod
    def stripe(cls, amount: int, currency: str) -> "Money":
        """From Stripe's ``amount``."""
        c = currency_code(currency)
        if isinstance(amount, bool) or not isinstance(amount, int):
            raise MoneyError("Stripe's amount is a whole number")
        if c in STRIPE_PADDED:
            if amount % 100:
                raise MoneyError(f"Stripe sends {c.upper()} in hundreds")
            return cls(amount // 100, c)
        return cls(amount, c)

    def to_stripe(self) -> int:
        return self.minor * 100 if self.currency in STRIPE_PADDED else self.minor

    def to_major(self) -> str:
        """Decimal text with exactly the currency's decimals: "49.99", "499", "1.234"."""
        e = exponent(self.currency)
        if e == 0:
            return str(self.minor)
        sign, digits = ("-" if self.minor < 0 else ""), str(abs(self.minor)).rjust(e + 1, "0")
        return f"{sign}{digits[:-e]}.{digits[-e:]}"

    def __str__(self) -> str:
        return f"{self.to_major()} {self.currency.upper()}"

    def _same(self, other: "Money") -> None:
        if not isinstance(other, Money) or self.currency != other.currency:
            raise MoneyError(f"{self.currency.upper()} does not compare with {getattr(other, 'currency', type(other).__name__).upper()}")

    def __add__(self, other: "Money") -> "Money":
        self._same(other)
        return Money(self.minor + other.minor, self.currency)

    def __sub__(self, other: "Money") -> "Money":
        self._same(other)
        return Money(self.minor - other.minor, self.currency)

    def __lt__(self, other: "Money") -> bool:
        self._same(other)
        return self.minor < other.minor

    def __le__(self, other: "Money") -> bool:
        self._same(other)
        return self.minor <= other.minor

    def __gt__(self, other: "Money") -> bool:
        self._same(other)
        return self.minor > other.minor

    def __ge__(self, other: "Money") -> bool:
        self._same(other)
        return self.minor >= other.minor
