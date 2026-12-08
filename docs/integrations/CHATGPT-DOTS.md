# ChatGPT Dots

OpenAI documents connected plugins for supported apps in Dots. Private custom MCP plugins can only be used if the Dot and workspace offer that connection. That behavior has not been verified for this server. Dots access by itself does not establish entitlement to create custom MCP plugins.

1. Connect the server as a private read-only ChatGPT plugin with a synthetic mailbox. Verify a normal chat can call `list_folders`.
2. Inspect the Dot's app access settings for the private plugin. If shown, explicitly enable it.
3. Ask the Dot to list one synthetic mailbox folder and validate the corresponding server event. Record the date, plan, workspace policy and result.
4. If the private plugin is absent, use it from an eligible ChatGPT surface or another MCP client.

[Getting started with your Dot](https://help.openai.com/en/articles/20001530-getting-started-with-your-dot) · [ChatGPT Learn dots](https://learn.chatgpt.com/docs/dots) · [Custom MCP availability](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)
