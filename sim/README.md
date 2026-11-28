# Simulations

Toy models for comparing designs. The parameters are invented, so read the results as relative, not absolute.

- **`gossip_sim.py`**: how many people a double-spender fools with no gossip, epoch gossip (as in Briolette) or epoch-plus-evidence gossip. The town is 96 wallets in 8 neighborhoods; the cheater either stays local or roams. Run `python3 gossip_sim.py [seeds]`.
- **`gossip_tiers_sim.py`**: bytes on the wire with six epoch sequences, comparing one-tier gossip, full gossip and the two-tier design (with and without holding off on unproven hints, and with wallets carrying sequences they don't rely on). Reports victims, bytes per frame, the share of frames that fit one Meshtastic packet, and epoch lag. Run `python3 gossip_tiers_sim.py [seeds]`; it imports the town from `gossip_sim.py`.
- **`ramp_cost_sim.py`**: a year of a card ramp with free top-ups, for a resident town and a tourist town. It weighs the provider's fee on each top-up, the chargebacks the reserve covers and the town's running costs against enrollment fees and breakage (credit that expires unspent), and prints the cash-out fee that breaks even and the patronage refund at a given fee. Then, for the town of residents, how the break-even fee rises as credit circulates (the town's costs grow with payments, the fee is paid once per unit that comes in) and the flat fee per payment that would cover the rest. Run `python3 ramp_cost_sim.py [fee]`.
- **`prorata_sim.py`**: long-run economics of pro-rata cumulative reward shares. It shows why unbounded early-adopter shares reward fake early orders. It comes from an earlier rewards design and is kept as the reason for the "bounded, closed cohort" rule in the principles.

Results from the current runs are in [`../formal/CivicGossip-RESULTS.md`](../formal/CivicGossip-RESULTS.md) and [`../formal/CivicTiered-RESULTS.md`](../formal/CivicTiered-RESULTS.md).
