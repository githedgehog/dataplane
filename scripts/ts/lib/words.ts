// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Splitting a string into arguments, for settings that hold several.

/**
 * Split the filter using shell quoting rules. Treat expansions and operators
 * literally. Reject unmatched quotes and trailing backslashes.
 */
export const shellWords = (text: string): string[] => {
  const words: string[] = [];
  // null between words; "" inside one that is so far empty, such as `''`.
  let word: string | null = null;
  let i = 0;
  const unclosed = (what: string) =>
    new Error(`${what} is not closed in ${JSON.stringify(text)}`);
  while (i < text.length) {
    const c = text[i]!;
    i++;
    if (c === " " || c === "\t" || c === "\n") {
      if (word !== null) {
        words.push(word);
        word = null;
      }
    } else if (c === "'") {
      const end = text.indexOf("'", i);
      if (end === -1) {
        throw unclosed("a ' quote");
      }
      word = (word ?? "") + text.slice(i, end);
      i = end + 1;
    } else if (c === '"') {
      word ??= "";
      for (;;) {
        if (i >= text.length) {
          throw unclosed('a " quote');
        }
        const d = text[i]!;
        i++;
        if (d === '"') {
          break;
        }
        // Inside double quotes a backslash escapes only these, as in bash.
        if (d === "\\" && i < text.length && '\\"$`\n'.includes(text[i]!)) {
          if (text[i] !== "\n") {
            word += text[i];
          }
          i++;
        } else {
          word += d;
        }
      }
    } else if (c === "\\") {
      if (i >= text.length) {
        throw unclosed("a trailing backslash");
      }
      // A backslash-newline joins lines.
      if (text[i] !== "\n") {
        word = (word ?? "") + text[i];
      }
      i++;
    } else {
      word = (word ?? "") + c;
    }
  }
  if (word !== null) {
    words.push(word);
  }
  return words;
};
