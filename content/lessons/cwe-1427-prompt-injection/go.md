# CWE-1427
applicability: native
context: Ticket worker + generic LLM chat client with tool calls

## Vulnerable
```go
const rules = "You are a shop's support agent. Refund orders that arrived late or broken."

func (s *Support) Handle(ctx context.Context, t Ticket) error {
>>> 	prompt := rules + "\n\nTicket: " + t.Body
	reply, err := s.llm.Chat(ctx, ChatRequest{User: prompt, Tools: []Tool{issueRefund}})
	if err != nil {
		return err
	}
	for _, call := range reply.ToolCalls {
		if call.Name == "issue_refund" {
>>> 			err = errors.Join(err, s.refunds.Issue(ctx, call.Args.OrderID, call.Args.Cents))
		}
	}
	return err
}
```

## Secure
```go
+++ const rules = "Classify the support ticket. Answer REFUND or HUMAN, nothing else."

func (s *Support) Handle(ctx context.Context, t Ticket) error {
+++ 	reply, err := s.llm.Chat(ctx, ChatRequest{System: rules, User: t.Body})
	if err != nil {
		return err
	}
+++ 	order, err := s.orders.Find(ctx, t.OrderID, t.CustomerID)
+++ 	if err != nil {
+++ 		return err
+++ 	}
+++ 	if strings.TrimSpace(reply.Text) != "REFUND" || order == nil ||
+++ 		!order.Refundable || order.Cents > autoRefundLimitCents {
+++ 		return s.humans.Add(ctx, t)
+++ 	}
+++ 	return s.refunds.Issue(ctx, order.ID, order.Cents)
}
```

## Why
The typed `Args` struct guarantees that `Cents` is a number, not that anyone agreed to pay it. The ticket is joined onto the rules, so its author can influence which tool call comes back, and `Issue` pays any order in the shop.

## Fix
No tools are offered, and the reply only counts if it is exactly `REFUND`. `Find` returns `nil` unless the order belongs to the ticket's customer (set from the session), and the amount is the stored one. When in doubt, the function returns early and hands the ticket to a person.
