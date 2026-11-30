# Walkthroughs

Five people's experience of a town on pave, step by step: what each one does and sees, what pave does underneath, and whether it's built. Two are customers, a resident ordering dinner and a visitor with a three-day transit pass. Three are businesses, a café, a restaurant and a bus. The gaps each walk turns up are collected at the end, as the next things to build. Where a step is built, its code and tests are named; where it isn't, the design is sketched from what pave already has.

The money here is a card ramp's credit ([ramps.md](../spec/ramps.md), "A card ramp"), shown in a wallet the way a reloadable card is: one balance, an "add money" button, and a code at the counter. Amounts are cents.

## 1. A resident orders dinner

Ana lives in town. She has the town's wallet on her phone and wants dinner delivered from a restaurant that's on the co-op.

| Step | What Ana does and sees | What pave does | Status |
|---|---|---|---|
| Join, once | Installs the wallet, gets a membership at the town office or online | The phone makes its own keys; the town enrolls it into a class and issues tickets anonymously from then on ([protocol.md](../spec/protocol.md)) | Built (`Node::enroll`) |
| Add money | "Add $40" with her card. The first time, a small joining fee if the town charges one. "Pending" isn't needed: it's credited when the card is captured | A top-up to the card ramp's account, carrying her wallet's commitment; credited less the reserve share, with the enrollment fee from a card's first top-up | Built (`CardRamp::scan`, SimPsp only); Gap: a real provider, and the wallet's add-money screen |
| Order | Orders on the restaurant's own site, as she does today | Her wallet builds the order's binding (hash of the order, total, delivery fee, a coarse cell, a commitment to the address, a deadline) | Built ([orders.md](../spec/orders.md)) |
| Pay | Sees "Pay $24.00 to Rosa's Kitchen, licence 4471" and taps pay | The invoice is the restaurant's, under a merchant ticket tagged with its licence, so her wallet shows whose it is; the payment commits to the binding | Built (`Node::merchant_of`, `merchant_invoice`) |
| Wait | Sees the courier assigned, and that they carry a co-op badge | The restaurant ships a parcel to her key; the co-op offers the delivery to couriers it has badged; custody moves as a coin | Built ([food.md](../spec/food.md), `demo/food_demo.py`) |
| At the door | Reads the seal code on the bag to the courier, or the courier scans it | The courier hands the parcel to her key; she retires it and posts the seal code; the deadline and seal are checked | Built |
| After | Optionally vouches for the courier and the restaurant | A zero-value coin to each, counted once per person per kind | Built |
| If it went wrong | "Didn't arrive" opens a dispute; a refund comes back as credit | A dispute on the parcel, with custody and photos as evidence; the restaurant refunds through an invoice | Built (disputes, food refund) |
| If her card is charged back | Nothing she sees, if it was hers | Traced to the restaurant; its coverage pays first | Built |

**What she never sees:** epochs, tickets, the reserve, the restaurant's cash-out, or which co-op courier key carried the bag. Her balance is one number, in dollars of town credit.

**What she'd ask:** "Can I get my money back out?" No: only businesses cash out. Residents earn and spend in town, and a resident who leaves spends it down or gives it away. A town could let residents cash out with the same fee as businesses, but the walk shows the reloadable-card answer works.

## 2. A visitor with a three-day transit pass

Ben is visiting for a long weekend. At the airport station he buys a three-day transit pass that also pays in the town's cafés and restaurants.

| Step | What Ben does and sees | What pave does | Status |
|---|---|---|---|
| Get the wallet | Scans a code on the ticket machine or a poster; installs the wallet, or uses a web wallet in the browser | Enrolls into a visitor class: a low-assurance class with its own limits, which the town defines ([boards.md](../spec/boards.md) counts by class) | Partial: classes exist; Gap: a visitor class and a browser wallet ([web.md](../spec/web.md) sketches it) |
| Buy the pass and load money | "3-day pass $25, plus $50 to spend" with his card, in one payment | One top-up credited to his wallet; his wallet then pays $25 of it to the transit agency, a certified merchant, which issues him the pass | Built (the agency issues the pass once paid; Gap: issuing it in the same step as the payment) |
| The pass | Sees "Pass valid until Monday 23:59" on the wallet's front, beside his balance | An indivisible coin of the agency's pass schema, from a budget the town issued it, transferred to a fresh key of his with a receipt committing to its terms (its kind and window) | Built (`issue_pass_budget`, `issue_pass`) |
| Ride | Taps his phone on the bus reader; it beeps green. No signal on the bus is fine | His wallet makes a zero-value split of the pass to the reader: it proves he holds it, moves nothing, and commits to the bus and the reader's clock. The reader checks it back to the agency's mint, the terms, the window by its own clock, and that it hasn't seen this pass ridden | Built (`ride`, `check_ride`; [`board/tests/transit.rs`](../board/tests/transit.rs)) |
| Share the pass? | A friend tries his pass on a copy of his phone | A reader that saw his ride refuses the copy at once. One that didn't takes it offline; the readers' records meet at the depot, the agency finds the pass ridden twice, revokes it, and issues Ben another | Built (`shared_passes`, `reissue_pass`); Gap: carrying the revoked list to readers at the depot is by hand |
| Several purchases | Taps to pay all weekend | Each payment's change is one more hop for his coin; after a few, his wallet swaps it with the ramp for a fresh one, online, in a moment | Built (`CardRamp::swap`); the wallet must be online now and then |
| Café | "Pay $4.50 to Bean There, licence 2209" from the same wallet | An ordinary payment in the ramp's credit to a merchant invoice | Built |
| Dinner | Pays a restaurant; tips the server | Two payments; the tip to the server's own key | Built |
| Pay by card at checkout | Buys a pie to take home: "Pay $12.00 to licence 4471, by card $12.87" | A top-up that pays one purchase: the card payment's reference commits to the invoice, and the ramp pays the merchant straight from its float, keeping back the reserve and a service fee for the card payment. His balance isn't touched, and a chargeback names this purchase | Built (`CardRamp::claim_purchase`); the fee's fixed part makes it costly for a coffee (`sim/ramp_cost_sim.py`) |
| Leaving | Sees "$11.20 left, expires in 7 days. Give it to a cause?" | What's left stays town credit. Visitors don't cash out. Expired, its backing goes to the reserve and back to the businesses as patronage | Expiry built; Gap: the wallet's warning, and giving a balance away |
| Lost phone | "My phone died" at the agency counter | The agency revokes the old pass's serial and issues another on the same terms; the balance needs recovery | Pass built (`reissue_pass`); Gap: the balance's recovery (W9 in [threats.md](threats.md)) |
| Card stolen? | If someone else loaded money with Ben's card, Ben charges it back with his bank as usual | The chargeback is traced to wherever the money went; a scam shop pays its own, an honest café's coverage pays for normal noise | Built |

**Ben's whole experience** is a card payment, a green beep, and taps to pay. He never learns what an epoch is.

**Run it:** `cargo run -p pave-ramp --example three_days` tells Ben's weekend as it runs: the card payment, the pass, two rides, coffee and dinner, a pie paid by card at checkout, the swap before brunch, what's left, and the businesses cashing out with a patronage refund.

**What the walk showed:**
- **The pass** was the one piece the visitor relies on most and the one not built; it is now.
- **Hops.** Ramp credit allows five offline hops, and every payment's change is one, so after three purchases a visitor's change, and the coin a café took from it, were too deep to pass on or cash out. Now a ramp ignores the limit (it retires what it takes), and a wallet swaps a deep coin online.
- **A judge that let a payment through and then refused it.** A coin landing exactly on the limit passed the payee's judge and was then refused when taken, after the payer had signed it away. Fixed in `Node::judge`.

## 3. The café

Bean There is a café that takes town credit.

| Step | What the owner does and sees | What pave does | Status |
|---|---|---|---|
| Sign up | Registers at the town office with its business licence; gets "Certified merchant 2209" | Its wallet asks under one pseudonym for the town; the registrar checks the licence and certifies the pseudonym, with a respend limit and a ration of merchant tickets per epoch | Built (`certify_merchant`, `answer_merchant`) |
| Payout account | Adds its business bank account | Registered under its trade key; a new account waits an epoch | Built (`CardRamp::register`) |
| A bond, if it wants | Optionally deposits $500 from that account for higher limits from day one | A bank transfer from its own account; anything else goes back | Built (`bonds`) |
| Take payments | The till shows the invoice code; customers tap | Payments to merchant tickets; works offline and syncs later | Built |
| Pay the baker | Pays the bakery $80 from the day's takings | Small takings pass on, offline too; a coin worth more than its respend limit can't | Built (respend limit) |
| Pay something larger in town | Wants to pay the roaster $900 from one big catering payment | It can't pass that coin on whole or split, nor swap it fresh (that would wash the limit off); it cashes it out | Built; Gap: a swapper reissuing large takings in limited pieces, at a rate set by its record |
| Cash out | "Cash out $1,200" | Its payment to the ramp; the town's fee; paid within its allowance, which grows with its record | Built |
| A chargeback | Sees "A $15 charge from Saturday was disputed. Covered by your coverage." | Traced to its cash-out; its earned coverage pays | Built |
| A large one | "A $300 charge was disputed. Respond?" with the receipt attached | It contests while it's open; if lost, it can dispute its share | Built (`contest`, share disputes) |
| End of quarter | "Patronage refund: $42" | What the reserve held beyond its target, by the fees it paid, at most those fees | Built (`patronage`) |

**What the walk shows:** the café's day works; its one sharp edge is a big catering payment it can't spend in town without the swapper. That's also where circulation pays the town: a café that spends its takings on town services never pays the cash-out fee (see the cost note below).

## 4. The restaurant

Rosa's Kitchen is the café's walk, plus delivery.

| Step | What it does and sees | What pave does | Status |
|---|---|---|---|
| Orders | Keeps its own ordering system | Its adapter checks each order's binding and invoices it | Built (orders profile) |
| Delivery | Offers each delivery to the co-op | A parcel, a dispatch job for badged couriers, custody, the seal | Built |
| Pays the co-op | Pays the delivery fee per order | Once, against the parcel's shipping receipt | Built |
| A courier no-show | The app re-offers the bag | Released and re-offered; a courier who took it and went quiet is disputed | Built |
| Tips and staff | Staff are paid in credit or cash, as today | Ordinary payments | Built |
| Refunds | Refunds a cold meal from the till | An invoice back to the customer | Built |

**What the walk shows:** nothing new is needed for the restaurant; it's the café's ramp story plus the existing food profile.

## 5. The bus

The transit agency runs buses, sells passes, and takes single fares.

| Step | What it does and sees | What pave does | Status |
|---|---|---|---|
| Set up | Certified as a merchant; the town issues it a pass budget | A budget for its pass schema, issued to its key, as a ramp's is | Built (`issue_pass_budget`) |
| Sell passes | Ticket machines and the wallet sell passes | A merchant payment, then the pass issued to the buyer's key | Built; Gap: in one step |
| Readers on buses | Each reader has a key and a clock, and syncs at the depot | Checks a ride offline; keeps the rides; meets the depot's records when it's back | Built (`check_ride`) |
| Catch sharing | The depot report shows "Pass 7f3a ridden twice" | The readers' records conflict: evidence, the serial found, revoked | Built (`shared_passes`); Gap: carrying the list back to readers |
| Single fares | A tap without a pass pays $2.50 | A payment to the bus's merchant ticket, which it can't pass on above its respend limit; it cashes out daily | Built |
| Settle | Cashes out fares and pass sales to its bank account | As any business | Built |
| Pay drivers | Payroll as today, or in credit | Ordinary payments | Built |

**What the walk shows:** the bus is mostly the pass, and the pass is mostly design from parts pave has.

## Fraudster paths

`cargo run -p pave-ramp --example fraudsters` runs nine attacks on the town above, each in a town of its own on the card ramp's default terms, and says where each was caught, by what, and who paid. `ramp/tests/fraud.rs` runs the same paths and fails if any of them comes out differently.

| Path | Caught | Who pays | Rows |
|---|---|---|---|
| 1. A stolen card, cashed out through a shell business | When the cardholder's chargeback lands, traced to the shell's cash-out; what's still due is withheld | The reserve: what the shell was paid before then, which the allowance and the new-account hold keep to the allowance for each epoch the chargeback takes (here $40.00 of $98.00). The shell owes it, from a bank account in someone's name | RP19, RP21 |
| 2. Friendly fraud: dinner, then a chargeback | At the network, when the business's receipt goes with the ramp's records; if the visitor wins anyway, deterministically, by tracing to the businesses the top-up reached | Won: nothing. Lost: the reserve, up to the business's earned coverage, and the business the rest, which it can dispute so the reserve takes it on | RP19 |
| 3. A certified scam shop respends a visitor's money | Offline, by the first wallet it tries to pay: its respend limit, across the coin's provenance, whole or split; and the ramp's swap check | Nothing paid out: what it was due is withheld | RP21, RP27, RP29 |
| 4. An uncertified scam shop pays an honest baker with it | At the baker's door, whose wallet shows how much came to the payer as a payment and refuses more than its cap; at its cash-out, by the reversal; and the pop-up, in the middle, is held: the ticket groups of its request batch are revoked from the next roll until it comes forward | Within the baker's cap, the reserve in good faith, as far as it's free; the baker the rest (here $24.71 of $28.71: a young town's reserve has little free) | RP20, RP27, RP33 |
| 5. A bond from a stolen or kited account | At once: a bond counts only from the business's own payout account | Nothing: it goes back | RP25 |
| 6. A business's wallet copied, its payouts redirected | By the business, on a new phone: a transfer from the account it had before the change replaces its trade key, and the copied key speaks for no one | Nothing if it acts within `trailing` epochs of the change | RP22 |
| 7. Two copies of a wallet spend the same credit offline | Where the two records first meet (here, the ramp): evidence naming the cheat, whose credential is refused everywhere the evidence reaches | The cheat's card: the second business claims for the coin no one takes, and the ramp charges the card whose credit was spent twice and bars it (or, if it declines, takes it from the card's next top-up) | K3, RP32 |
| 8. A transit pass shared between two phones | At once on a bus that saw it ridden; otherwise at the depot, which revokes it | The agency: the copy's rides until the buses sync | TR1, TR7 |
| 9. One board member changes the fees | At once: only a quorum's resolution changes terms | Nothing | RP28 |

**What the paths show:**

- **Coverage pays only from what the reserve has free.** The reserve kept back from a top-up goes first to that top-up's own chargeback, so in a town with few top-ups a business's coverage pays little or nothing (paths 3 and 4) and the business carries its share until it disputes it. The town can now fund the reserve from accounts its board lists (its treasury's, an insurer's): first-loss money that covers businesses from the start and is never refunded to them as patronage.
- **The certified merchant is where liability stops.** A certified shop's scam is caught before anything leaves (path 3). An uncertified one's lands on whoever it paid (path 4). That business's wallet now shows how much of a payment its payer was itself paid, and refuses more than the business's cap. Within the cap, the reserve covers the business's share in good faith, and the people in the middle are held: their request batches' ticket groups are revoked from the next roll.

## The gaps, in order

The walks share a short list, most important first:

1. **The transit pass:** built, with what's left small: issuing a pass in the same step as its payment, and carrying revoked serials to readers at the depot.
2. **The wallet's screens:** add money, the balance and its expiry, the pass, "pay to licence 2209", and giving a balance away. [`mobile/`](../mobile/) has the wallet library; these screens aren't built.
3. **A visitor class:** a low-assurance class for people in town for days, with its own limits, and a browser wallet for those who won't install one.
4. **The swapper for large takings:** the ramp now swaps its credit and carries chargeback claims; what's left is reissuing a merchant's large takings in limited pieces, at a rate set by its record, so a business can spend a big payment in town.
5. **Recovery:** a lost phone's pass and balance (W9).
6. **A real provider** behind `Rails`.
7. **From the fraudster paths:** all four are built: a double spend of card credit is the card's to pay, credit paid on is shown, capped and covered with its passers held, a stolen trade key can be replaced, and a town can fund its reserve. Still open: refusing a held wallet at once through gossip rather than when its tickets run out, and returning a funder's money, which is a board decision.

## Cost note: circulation

A business that spends its takings in town (the baker, the roaster, the bus) never pays the cash-out fee, so a unit of credit pays the fee once, when someone finally takes it out, however many times it changes hands first. The town's costs don't work that way: boards, gossip and disputes grow with the number of payments, not with the money that came in. As credit circulates faster, and as federated towns accept each other's credit, a cash-out fee may stop covering the system's costs, and a small transaction fee may be needed. [`sim/ramp_cost_sim.py`](../sim/ramp_cost_sim.py) models it.
