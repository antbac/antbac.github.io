# CWE-1427
applicability: native
context: C++ ticket worker + generic LLM chat client with tool calls

## Vulnerable
```cpp
const std::string RULES = "You are a shop's support agent. Refund orders that arrived late or broken.";

void handle_ticket(const Ticket& ticket) {
>>>     std::string prompt = RULES + "\n\nTicket: " + ticket.body;
    Reply reply = llm.chat("", prompt, {ISSUE_REFUND});
    for (const ToolCall& call : reply.tool_calls) {
        if (call.name == "issue_refund")
>>>             refunds.issue(call.args.at("order_id"), std::stol(call.args.at("cents")));
    }
}
```

## Secure
```cpp
+++ const std::string RULES = "Classify the support ticket. Answer REFUND or HUMAN, nothing else.";

void handle_ticket(const Ticket& ticket) {
+++     Reply reply = llm.chat(RULES, ticket.body, {});
+++     std::optional<Order> order = orders.find(ticket.order_id, ticket.customer_id);
+++     if (reply.text == "REFUND" && order && order->refundable
+++             && order->cents <= AUTO_REFUND_LIMIT_CENTS)
+++         refunds.issue(order->id, order->cents);
+++     else
+++         human_queue.add(ticket);
}
```

## Why
This has nothing to do with memory safety: the code handles its strings correctly and is still exploitable. The ticket becomes part of the instructions, and the arguments the model sends back go straight to `refunds.issue`, so the attacker's text chooses which order is paid and how much.

## Fix
The model gets no tools, and its answer is compared with one exact word. The order is looked up by both its number and the ticket's customer (set from the session), and the amount is the one stored with the order. An odd or manipulated answer ends up with a person, not in a payment.
