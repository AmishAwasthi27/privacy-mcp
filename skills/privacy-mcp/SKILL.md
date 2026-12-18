---
name: privacy-mcp
description: Answer questions about sensitive local documents (bank statements, account sheets, insurance policies, marksheets, medical, HR or legal files) without their raw personal data entering the chat. Use when the user types /privacy-mcp or asks about a private file.
---

# /privacy-mcp: private document analysis

The user wants a question answered about a sensitive file on their computer.
Their request ($ARGUMENTS) names the file and the question, for example:
`/privacy-mcp ~/Documents/statement.xlsx how much did I spend on rent?`

## Rules
1. Never open, read, print, search or upload the file yourself. Its raw contents
   must never enter this conversation.
2. If the `private_summary` tool from the privacy-mcp MCP server is available,
   call it with `file_path` = the file's absolute path and `query` = the question.
3. Otherwise run this command in a terminal and use only what it prints:
   `privacy-mcp process "<absolute file path>" "<question>" --dialog`
   A window opens on the user's screen showing exactly what will be shared; the
   command prints the sanitized text only if the user approves.
4. Answer from that output alone. Tokens such as PERSON_001 or BANK_ACCOUNT_002 are
   pseudonyms: keep them as they are and never guess the real values. Totals and
   ranges were computed locally and are exact.
5. If the tool refuses or the user declines, say so. Do not fall back to reading
   the file.
