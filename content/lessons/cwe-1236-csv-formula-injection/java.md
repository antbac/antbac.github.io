# CWE-1236
applicability: native
context: Spring MVC + Apache Commons CSV

## Vulnerable
```java
@GetMapping(value = "/admin/tickets.csv", produces = "text/csv")
public void exportTickets(HttpServletResponse response) throws IOException {
    response.setHeader("Content-Disposition", "attachment; filename=\"tickets.csv\"");
    try (CSVPrinter csv = new CSVPrinter(response.getWriter(), CSVFormat.DEFAULT)) {
        csv.printRecord("id", "customer_email", "subject", "amount");
        for (Ticket t : tickets.findAllByOrderByIdAsc()) {
>>>             csv.printRecord(t.getId(), t.getCustomerEmail(), t.getSubject(), t.getRefundAmount());
        }
    }
}
```

## Secure
```java
private static final Pattern FORMULA_START = Pattern.compile("^[=+\\-@\\t\\r\\uFF1D\\uFF0B\\uFF0D\\uFF20]");

// Text that a spreadsheet would run as a formula gets a leading ' so it shows as text.
static String text(String value) {
+++     return value != null && FORMULA_START.matcher(value).find() ? "'" + value : value;
}

@GetMapping(value = "/admin/tickets.csv", produces = "text/csv")
public void exportTickets(HttpServletResponse response) throws IOException {
    response.setHeader("Content-Disposition", "attachment; filename=\"tickets.csv\"");
    try (CSVPrinter csv = new CSVPrinter(response.getWriter(), CSVFormat.DEFAULT)) {
        csv.printRecord("id", "customer_email", "subject", "amount");
        for (Ticket t : tickets.findAllByOrderByIdAsc()) {
+++             csv.printRecord(t.getId(), text(t.getCustomerEmail()), text(t.getSubject()), t.getRefundAmount());
        }
    }
}
```

## Why
`CSVPrinter` takes care of separators and quotes, but it has no option to neutralize formulas. The customer-supplied subject and email are written unchanged, so `=HYPERLINK(...)` or `@SUM(...)` becomes a live formula when someone opens `tickets.csv` in Excel.

## Fix
Every user-supplied text column goes through `text()`, which prefixes `'` when the value starts with `=`, `+`, `-`, `@`, tab, CR or a full-width form. The numeric `id` and the `BigDecimal` amount are passed as numbers, so a negative refund still sums correctly.
