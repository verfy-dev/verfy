# Mijoz botining oldida Verfy

[English](README.md)

Botingiz "divan 3 900 000 so'm" demoqchi. Narxingiz esa 4 500 000. Mijoz birinchisini o'qimasligi kerak.

Shu ikki fayl AI bilan mijoz orasida turadi. Har bir javob sizning narxingiz, muddatingiz va qoidangiz bilan solishtiriladi. Buni boshqa AI emas, aniq qoidalar qiladi. To'g'ri javob o'zgarmasdan ketadi. Noto'g'ri narx, noto'g'ri muddat yoki siz bermagan va'da o'rniga mijoz o'z tilida "Buni aniq aytish uchun operatorimiz javob beradi" degan gapni oladi.

| Fayl | Kimga | Kerak |
|---|---|---|
| [`verfy_bot.py`](verfy_bot.py) | aiogram, python-telegram-bot, istalgan Python bot | Python 3.9 yoki yangiroq, paketsiz |
| [`verfy_bot.mjs`](verfy_bot.mjs) | grammY, Telegraf, istalgan Node bot | Node 18 yoki yangiroq, paketsiz |

## O'rnatish

1. Haqiqatni yozing: `verfy truth draft narxlar.txt --business "Do'kon"`. Chiqqan qoralamani ro'yxatingiz bilan solishtiring, keyin `verfy truth accept --by "ismingiz"`.
2. `verfy truth connect` botning kalitini bir marta ko'rsatadi. Uni bot ishlaydigan joyga `VERFY_BOT_KEY` nomi bilan qo'ying.
3. Fayllardan birini botingiz yoniga ko'chiring va AI javobini yuboradigan qatorni o'zgartiring:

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

Mijozdan oldin o'zingiz sinab ko'ring: `verfy truth guard --message "Divan qancha?" --answer "3 900 000 so'm"`.

Narx o'zgardimi? Haqiqat faylini tuzating, keyin `verfy truth connect --id bot_...`. Kalit o'zgarmaydi, keyingi javob yangi narx bilan solishtiriladi.

## Verfy javob bermasa

Bot ko'pi bilan ikki soniya kutadi. Keyin `on_error` (Node'da `onError`) hal qiladi: `"send"` (odatdagisi) botning o'z javobini tekshirmasdan yuboradi, `"stop"` esa `fallback` gapini yuboradi. Ketma-ket uch marta javob kelmasa, 30 soniya so'ralmaydi, mijoz kutib qolmaydi. Kalit noto'g'ri bo'lsa ham shunday, bu botning jurnaliga yoziladi.

## Nimani qilmaydi

- Faqat haqiqat faylingizdagi narx, muddat va ha/yo'q qoidalarni solishtiradi. Javobning qolgan qismi haqida hech narsa demaydi. Aniq o'qib bo'lmagan javob ketadi va panelda "noaniq" deb sanaladi.
- Botni xatosiz qilib bermaydi. To'xtatilgan va noaniq javoblarni vaqti-vaqti bilan ko'rib turing.
- Xabar va javob solishtirish uchun Verfy Cloud'ga boradi. Ular saqlanmaydi va jurnalga yozilmaydi. To'xtatilgan javobning faqat hukmi, vaqti va xeshi 90 kun turadi.
