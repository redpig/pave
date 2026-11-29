"""Can a card ramp let people top up free and still pay its way?

A toy model of a year of a card ramp (spec/ramps.md, "Paying for the
town"). The parameters are invented: read the results as relative.

What comes in: the businesses' cash-out fee on what they take out, a
one-time enrollment fee per new card, and breakage: credit that expires
unspent, whose backing the reserve keeps. What goes out: the provider's
fee on every top-up (a share and a fixed part), the share of chargebacks
the reserve covers rather than the businesses that took the money, and
the town's running costs.

For each kind of town it prints the cash-out fee that breaks even with
free top-ups, and, at a set cash-out fee, what's left to go back to the
businesses as a patronage refund.

    python3 ramp_cost_sim.py [cash-out fee, as a fraction, e.g. 0.03]
"""

import sys

# The provider's fee on a card top-up: a share and a fixed part.
CARD_SHARE = 0.025
CARD_FIXED = 0.30
# The town's running costs for a year: boards, clerks, panels' pay.
OPERATIONS = 40_000.0

TOWNS = {
    # name: (top-ups a year, share from visitors, mean top-up, new cards a
    #        year, enrollment fee, visitors' breakage, residents' breakage,
    #        chargebacks the reserve covers: visitors', residents')
    "resident town": (2_000_000, 0.10, 50.0, 2_000, 0.0, 0.08, 0.005, 0.002, 0.0005),
    "tourist town": (2_000_000, 0.60, 80.0, 15_000, 0.0, 0.08, 0.005, 0.002, 0.0005),
    "tourist town, enrollment 2": (2_000_000, 0.60, 80.0, 15_000, 2.0, 0.08, 0.005, 0.002, 0.0005),
    "tourist town, little breakage": (2_000_000, 0.60, 80.0, 15_000, 0.0, 0.02, 0.005, 0.002, 0.0005),
}


def year(v_in, visitors, mean, new_cards, enroll, b_vis, b_res, cb_vis, cb_res):
    """What a year costs and brings in, before the cash-out fee."""
    v_vis, v_res = v_in * visitors, v_in * (1 - visitors)
    breakage = v_vis * b_vis + v_res * b_res
    v_out = v_in - breakage
    card = v_in * CARD_SHARE + (v_in / mean) * CARD_FIXED
    chargebacks = v_vis * cb_vis + v_res * cb_res
    costs = card + chargebacks + OPERATIONS
    income = breakage + new_cards * enroll
    return v_out, costs, income


def main():
    fee = float(sys.argv[1]) if len(sys.argv) > 1 else 0.03
    print(f"Free top-ups; the provider takes {CARD_SHARE:.1%} + {CARD_FIXED:.2f} a top-up; running costs {OPERATIONS:,.0f} a year.\n")
    print(f"{'town':32} {'break-even fee':>15} {'refund at ' + format(fee, '.1%'):>16} {'of the fees':>12} {'beyond, kept':>14}")
    for name, p in TOWNS.items():
        v_out, costs, income = year(*p)
        breakeven = max(0.0, (costs - income) / v_out)
        fees = fee * v_out
        over = max(0.0, fees + income - costs)
        # A refund returns what the businesses overpaid, at most their fees;
        # anything beyond stays in the reserve for the town to vote on.
        refund = min(fees, over)
        print(f"{name:32} {breakeven:>15.2%} {refund:>16,.0f} {refund / fees:>12.0%} {over - refund:>14,.0f}")
    print("\nWhere little expires, free card top-ups need a cash-out fee above what merchants pay")
    print("to take cards, because the provider charges on every top-up: cheaper rails (a bank")
    print("transfer) or a small top-up fee close the gap. Where visitors leave credit behind, the")
    print("fee can be far lower, and what's over goes back to the businesses that paid it.")
    circulation(fee)


# The town's cost per payment (boards, gossip, disputes), and the mean payment.
PER_PAYMENT = 0.01
MEAN_PAYMENT = 15.0


def circulation(fee):
    """A town of residents as its credit circulates faster: each unit pays
    the cash-out fee once, when it leaves, but the town's costs grow with
    the number of payments. The break-even cash-out fee, and the flat fee
    per payment that would cover the rest at the given cash-out fee."""
    v_in, visitors, mean, new_cards, enroll, b_vis, b_res, cb_vis, cb_res = TOWNS["resident town"]
    v_out, costs, income = year(*TOWNS["resident town"])
    print(f"\nA town of residents, with each payment costing the town {PER_PAYMENT:.2f}; the mean payment {MEAN_PAYMENT:.0f}.")
    print(f"{'hands each unit passes':24} {'payments a year':>16} {'break-even fee':>15} {'per payment at ' + format(fee, '.1%'):>22}")
    for velocity in (1, 3, 10, 30):
        payments = v_in * velocity / MEAN_PAYMENT
        all_costs = costs + payments * PER_PAYMENT
        breakeven = max(0.0, (all_costs - income) / v_out)
        short = max(0.0, all_costs - income - fee * v_out)
        print(f"{velocity:<24} {payments:>16,.0f} {breakeven:>15.2%} {short / payments:>22.4f}")
    print("A cash-out fee is paid once per unit that comes in; the town's costs are paid per")
    print("payment. Credit that circulates, in town or across federated towns, needs either a")
    print("higher cash-out fee or a small fee per payment.")


# The card ramp's defaults: the reserve kept back from each card payment.
RESERVE = 0.02


def checkout():
    """A top-up at checkout pays one purchase, and passes the provider's fee
    on to the payer as a service fee. What a purchase costs over its price,
    paid that way and from a balance preloaded in one top-up (which pays
    the fee once, shared over its purchases, and loses only the reserve)."""
    print(f"\nAt checkout, the payer pays the reserve ({RESERVE:.0%}) and the card's fee ({CARD_SHARE:.1%} + {CARD_FIXED:.2f}) on each purchase.")
    print(f"{'purchase':>9} {'charged at checkout':>20} {'over the price':>15} {'preloaded, free top-up':>23}")
    for price in (3.0, 5.0, 15.0, 50.0, 150.0):
        charged = (price + CARD_FIXED) / (1 - RESERVE - CARD_SHARE)
        preload = price / (1 - RESERVE)
        print(f"{price:>9.2f} {charged:>20.2f} {charged / price - 1:>15.1%} {preload / price - 1:>23.1%}")
    print("The fixed part of the card's fee makes checkout cost 15% on a coffee and about 5% on")
    print("a dinner, against the 2% reserve on a preloaded balance. Checkout suits larger")
    print("purchases, and what's charged back always names its purchase; a balance suits small ones.")


if __name__ == "__main__":
    main()
    checkout()
