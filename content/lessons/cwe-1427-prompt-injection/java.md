# CWE-1427
applicability: native
context: Spring service + generic LLM chat client with tool calls

## Vulnerable
```java
static final String RULES = "You are a shop's support agent. Refund orders that arrived late or broken.";

public void handle(Ticket ticket) {
>>>     String prompt = RULES + "\n\nTicket: " + ticket.body();
    Reply reply = llm.chat("", prompt, List.of(ISSUE_REFUND));
    for (ToolCall call : reply.toolCalls()) {
        if (call.name().equals("issue_refund")) {
>>>             refunds.issue(call.arg("orderId"), new BigDecimal(call.arg("amount")));
        }
    }
}
```

## Secure
```java
+++ static final String RULES = "Classify the support ticket. Answer REFUND or HUMAN, nothing else.";

public void handle(Ticket ticket) {
+++     Reply reply = llm.chat(RULES, ticket.body(), List.of());
+++     Optional<Order> order = orders.findByIdAndCustomerId(ticket.orderId(), ticket.customerId())
+++             .filter(Order::refundable)
+++             .filter(o -> o.total().compareTo(AUTO_REFUND_LIMIT) <= 0);
+++     if (reply.text().strip().equals("REFUND") && order.isPresent()) {
+++         refunds.issue(order.get().id(), order.get().total());
+++     } else {
+++         humanQueue.add(ticket);
+++     }
}
```

## Why
The ticket text and the shop's rules become one string, so the model can't reliably tell who wrote which part. The code then treats the tool call as a trusted decision. In reality its `orderId` and `amount` may have been written by the attacker.

## Fix
The model returns one word and has no tools. The repository query only finds orders that belong to the ticket's customer (set from the session), and both the refund rules and the amount come from the order itself. If the model says anything other than `REFUND`, or a check fails, a person takes over.
