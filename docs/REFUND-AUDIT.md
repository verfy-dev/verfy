# A free 60-day refund audit

For a company whose AI agent makes refunds, for its own shop or for its customers. In an afternoon you learn how often the
agent refunded wrongly in the last 60 days, how much it cost, and what a promise to pay for its mistakes would have to
cost. You run it yourself, on your own computer, with your own key.

It is free, and you owe nothing afterwards.

## What you need

- The refunds: a Shopify token that can only read (`read_orders`, `read_returns`), or a Stripe restricted key that can only
  read refunds, plus your shop's orders as a file.
- Your refund rules: the window in days, whether goods must come back, when shipping is refunded, goodwill.
- **The list of refunds the agent made**, from your own logs: one refund id on each line. Shopify and Stripe do not know
  whether an agent or a person made a refund, so without this list the numbers are about both.
- Python 3.10 or newer, and a Verfy Cloud account to connect the computer to.

## The steps

```bash
pip install verfy
verfy init --url https://verfy.dev --code CODE       # the code: Dashboard > Devices
verfy guarantee policy --new refund-policy.json      # then edit it to your rules
export SHOPIFY_TOKEN=...
verfy reconcile shopify --shop my-shop --since 60d --policy refund-policy.json --audit --only agent-refunds.txt
verfy history --export audit
```

For Stripe: `export STRIPE_KEY=...` and `verfy reconcile stripe --orders orders.json ...`; the form of the orders file is in
[refund-policy.md](spec/refund-policy.md#the-facts-it-is-compared-with).

## What you get

- Each refund that was more than the policy allowed, with what was due, and the kind of mistake.
- The number of refunds, the number of mistakes, the error rate and its 95 % upper bound. No mistake in 100 refunds means
  "below 3 %", not "none".
- What was lost, the average and the largest loss, and what customers should still get.
- The lowest price that carries a promise with a given limit for each mistake.
- A folder with the payments (without real ids), the summary and a script of plain Python that works every figure out
  again without Verfy.

## Read these before you trust the numbers

- **Look at ten findings by hand**, five called wrong and five called right. If the policy file does not say what your shop
  really does, the numbers are about the wrong rules. Change it and run it again.
- A refund a person approved in the shop counts like any other: the list decides what is the agent's.
- Where something is not known (was it delivered, did it come back, why did the customer ask), the refund is not called
  wrong. The finding says what is missing, for a person to look at.
- Refunds in another currency than the order's, or without an order, are counted as not judged and listed.

## What leaves your computer

Your key does not. Every id is replaced with a number (`o1`, `r1`) before anything is sent. Verfy Cloud gets amounts,
quantities, dates and one word for the reason, works out what was due, and keeps the counts and sums. It has no field for
a name, an address, an email or a card number, and refuses a request that holds any other field.

## What has not been tried yet

The rules and the arithmetic are tested on made-up shops. No real shop has run this yet, so expect a field that reads
differently in yours: write to contact@verfy.dev with the error, without any customer's data.
