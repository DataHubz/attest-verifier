import type { MessageKey } from "@/i18n/catalog";
import type { Vars } from "@/i18n/core";

/**
 * A message for people, by its catalog key and values (src/i18n/messages/send*.ts), translated where it's shown: by a
 * route for the request's language, or by a page with useT(). Safe to import from server and client code (types only).
 */
export interface Msg {
  key: MessageKey;
  vars?: Vars;
}

/** A finding for people (a check that failed): in English (`text`), and by key for the page's language. */
export type Problem = Msg & { text: string };
export const problem = (key: MessageKey, text: string, vars?: Vars): Problem => ({ key, text, vars });

/**
 * An error with a message for people: `message` stays the English text (logs, tests and API clients that read it as
 * before), and `msg` is the same message by key, translated where the error is answered or shown.
 */
export class LocalizedError extends Error {
  constructor(
    message: string,
    readonly msg?: Msg
  ) {
    super(message);
  }
}

/** An error's message for people, in the language of `t`: its key when it has one, else its message. */
export function errorText(e: unknown, t: (key: MessageKey, vars?: Vars) => string): string {
  if (e instanceof LocalizedError && e.msg) return t(e.msg.key, e.msg.vars);
  return e instanceof Error ? e.message : String(e);
}

/** What an error says, to pass on: its key when it has one, else its English message. */
export const msgOf = (e: unknown): Msg | string => (e instanceof LocalizedError && e.msg ? e.msg : e instanceof Error ? e.message : String(e));
