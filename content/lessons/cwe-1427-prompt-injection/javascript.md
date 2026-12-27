# CWE-1427
applicability: native
context: Express + generic LLM chat client with tool calls

## Vulnerable
```javascript
const RULES = "You are a shop's support agent. Refund orders that arrived late or broken.";

app.post("/tickets", requireLogin, async (req, res) => {
>>>   const prompt = `${RULES}\n\nTicket: ${req.body.message}`;
  const reply = await llm.chat({ user: prompt, tools: [issueRefundTool] });
  for (const call of reply.toolCalls) {
    if (call.name === "issue_refund") {
>>>       await refunds.issue(call.args.orderId, call.args.amount);
    }
  }
  res.sendStatus(202);
});
```

## Secure
```javascript
+++ const RULES = "Classify the support ticket. Answer REFUND or HUMAN, nothing else.";

app.post("/tickets", requireLogin, async (req, res) => {
+++   const { message, orderId } = req.body;
+++   if (typeof message !== "string" || typeof orderId !== "string") return res.sendStatus(400);
+++   const reply = await llm.chat({ system: RULES, user: message, tools: [] });
+++   const order = await orders.findOne({ id: orderId, customerId: req.user.id });
+++   if (reply.text.trim() === "REFUND" && order?.refundable && order.total <= AUTO_REFUND_LIMIT) {
+++     await refunds.issue(order.id, order.total);
+++   } else {
+++     await humanQueue.add({ customerId: req.user.id, orderId, message });
+++   }
  res.sendStatus(202);
});
```

## Why
`requireLogin` proves who wrote the ticket, but the refund isn't tied to that person. The message is mixed into the instructions, the model can be talked into calling `issue_refund`, and the handler pays the `orderId` and `amount` it was given, even for someone else's order.

## Fix
The model only classifies. The customer comes from the session, the order is looked up as *theirs*, and the amount is read from the database. The attacker does choose `orderId` in the request, which is fine: the ownership check limits it. Any unexpected answer goes to a human.
