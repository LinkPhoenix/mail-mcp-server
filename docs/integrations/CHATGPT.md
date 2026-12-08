# ChatGPT

OpenAI documents full custom MCP support on ChatGPT web for eligible Business, Enterprise and Edu workspaces. Business creation is reserved for owners and admins. Enterprise and Edu can delegate creation through RBAC. Workspace policy and entitlements apply.

1. In the eligible ChatGPT workspace, select **Plugins → + → Add custom MCP server**.
2. Enter the deployed `https://mail-mcp.example.com/mcp` URL and choose OAuth and Dynamic Client Registration when prompted. Add ChatGPT's exact displayed callback to the server's allowed redirects.
3. Complete OAuth consent on your mail server using a synthetic mailbox. Install the private connection and try `list_folders` in a normal chat.

Hosted ChatGPT was not exercised. This server has no interactive UI and no company-knowledge-specific search/fetch tools. [OpenAI Help](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt) · [Plugin OAuth](https://developers.openai.com/plugins/build/auth)
