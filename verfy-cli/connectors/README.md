# Verfy in front of a customer bot

[O'zbekcha](README.uz.md)

Your bot is about to say "the sofa is 3 900 000". Your price list says 4 500 000. The customer should not read the first one.

These two files put Verfy between the AI and the customer. Each answer is compared with your own prices, times and rules, by rules and not by another AI. A correct answer goes out as it is. A wrong price, a wrong time or a promise you never made is replaced by "our operator will confirm the exact answer for you", in the customer's language.

| File | For | Needs |
|---|---|---|
| [`verfy_bot.py`](verfy_bot.py) | aiogram, python-telegram-bot, any Python bot | Python 3.9 or newer, no packages |
| [`verfy_bot.mjs`](verfy_bot.mjs) | grammY, Telegraf, any Node bot | Node 18 or newer, no packages |

## Set it up

1. Write down what is true. `verfy truth draft prices.txt --business "Shop"`, read the draft next to your list, then `verfy truth accept --by "your name"`.
2. `verfy truth connect` prints the bot's key once. Put it in the bot's environment as `VERFY_BOT_KEY`.
3. Copy one of the files next to your bot and change the line that sends the AI's answer:

```python
from verfy_bot import Guard
guard = Guard()

await message.answer(await guard.acheck(message.text, reply))   # aiogram, python-telegram-bot
```

```js
import { Guard } from "./verfy_bot.mjs";
const guard = new Guard();

await ctx.reply(await guard.check(ctx.message.text, reply));    // grammY, Telegraf
```

Try it before a customer does: `verfy truth guard --message "Divan qancha?" --answer "3 900 000 so'm"`.

Prices changed? Edit the truth file, then `verfy truth connect --id bot_...`. The key stays the same and the next answer is compared with the new prices.

## When Verfy is slow or away

The bot waits two seconds at most. Then `on_error` (`onError` in Node) decides: `"send"`, the default, sends the bot's own answer unchecked; `"stop"` sends `fallback`. After three failures in a row Verfy is not asked for 30 seconds, so customers do not wait. A wrong key works the same way, and the bot's log says so.

## Any other language

```
POST https://verfy.dev/api/v1/truth/guard
Authorization: Bearer vtk_...
Content-Type: application/json

{ "message": "Divan qancha?", "answer": "3 900 000 so'm" }
```

```json
{ "decision": "stop", "send": "Buni aniq aytish uchun operatorimiz javob beradi.", "why": [ ... ], "note": [], "checked": true }
```

Send `send` to the customer, whatever `decision` says.

## What it does not do

- It compares prices, times and yes/no rules that are in your truth file. It says nothing about the rest of an answer, and an answer it cannot read clearly goes out and is counted as "unclear" on your dashboard.
- It does not make a bot faultless. Look at the stopped and unclear answers from time to time.
- Messages and answers are sent to Verfy Cloud to be compared. They are not stored and not logged; the verdict, the time and a hash of a stopped answer are kept for 90 days.
