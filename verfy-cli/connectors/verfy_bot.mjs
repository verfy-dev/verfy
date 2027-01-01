/**
 * Verfy in front of a bot: an answer with a wrong price, time or promise does not reach the customer.
 *
 * One file, nothing to install, Node 18 or newer. Copy it next to your bot and set VERFY_BOT_KEY (`verfy truth connect`
 * gives the key). Then, where the bot sends what the AI wrote:
 *
 *     import { Guard } from "./verfy_bot.mjs";
 *     const guard = new Guard();
 *
 *     await ctx.reply(await guard.check(ctx.message.text, reply));    // grammY, Telegraf, anything else
 *
 * `check` gives back the text to send: the answer itself, or a sentence that a person will answer. Check only what the AI
 * wrote, not your own menus. The customer's message and the answer go to Verfy to be compared and are kept nowhere.
 *
 * When Verfy does not answer within two seconds, `onError` decides: "send" (default) sends the bot's answer unchecked,
 * "stop" sends `fallback`. A bot never waits longer and never breaks because of this file.
 *
 * MIT license. https://verfy.dev
 */

export const VERSION = "1.0.0";
const FALLBACK = "Buni aniq aytish uchun operatorimiz javob beradi.";
const ANSWER_MAX = 20_000, MESSAGE_MAX = 4_000;
const REST_AFTER = 3, REST_MS = 30_000; // this many failures in a row, then no question for this long

class NotChecked extends Error {}

export class Guard {
  #key; #url; #failed = 0; #restUntil = 0;

  constructor({ key = process.env.VERFY_BOT_KEY, onError = "send", fallback = FALLBACK, timeoutMs = 2000, url = "https://verfy.dev", log = console.warn } = {}) {
    key = (key ?? "").trim();
    if (!/^vtk_[A-Za-z0-9_-]+$/.test(key)) throw new Error("set VERFY_BOT_KEY to the key `verfy truth connect` gave (it starts with vtk_)");
    if (onError !== "send" && onError !== "stop") throw new Error('onError is "send" or "stop"');
    const at = new URL(url);
    if (at.protocol !== "https:" && !(at.protocol === "http:" && ["127.0.0.1", "localhost"].includes(at.hostname))) throw new Error("url starts with https://");
    this.#key = key;
    this.#url = at.href.replace(/\/+$/, "") + "/api/v1/truth/guard";
    Object.assign(this, { onError, fallback, timeoutMs, log });
  }

  /** The text to send to the customer. */
  async check(message, answer) {
    return (await this.ask(message, answer)).send;
  }

  /** `{ decision: "send" | "stop", send, why, note, checked }`. Never throws. */
  async ask(message, answer) {
    if (typeof answer !== "string" || !answer.trim()) return { decision: "send", send: answer, why: [], note: [], checked: false };
    try {
      return await this.#get(typeof message === "string" ? message : "", answer);
    } catch (e) {
      const why = e instanceof NotChecked ? e.message : e?.name === "TimeoutError" ? `no answer in ${this.timeoutMs / 1000} s` : (e?.name ?? "error");
      this.log?.(`Verfy did not check this answer (${why}); onError=${this.onError}`);
      const stop = this.onError === "stop";
      return { decision: stop ? "stop" : "send", send: stop ? this.fallback : answer, why: [], note: [], checked: false };
    }
  }

  async #get(message, answer) {
    if (answer.length > ANSWER_MAX) throw new NotChecked("longer than 20 000 characters");
    if (Date.now() < this.#restUntil) throw new NotChecked("Verfy did not answer several times; it is asked again in a moment");
    try {
      const r = await fetch(this.#url, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${this.#key}`, "user-agent": `verfy-bot-js/${VERSION}` },
        body: JSON.stringify({ message: message.slice(0, MESSAGE_MAX), answer }),
        redirect: "manual", // the key goes to one address only
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (r.status !== 200) throw new NotChecked(r.status === 401 ? "the key is not valid" : `status ${r.status}`);
      const got = await r.json();
      if (!["send", "stop"].includes(got?.decision) || typeof got.send !== "string" || !got.send.trim()) throw new NotChecked("an answer that cannot be read");
      this.#failed = 0;
      return got;
    } catch (e) {
      if (++this.#failed >= REST_AFTER) {
        this.#failed = 0;
        this.#restUntil = Date.now() + REST_MS;
      }
      throw e;
    }
  }
}
