# CWE-362
applicability: native
context: ASP.NET Core + EF Core wallet withdrawal

## Vulnerable
```csharp
[HttpPost("wallet/withdraw")]
public async Task<IActionResult> Withdraw(WithdrawRequest req)
{
    if (req.Amount <= 0) return BadRequest("Invalid amount");
    var wallet = await _db.Wallets.SingleAsync(w => w.UserId == User.GetId());
>>>     if (wallet.Balance < req.Amount)
        return BadRequest("Insufficient funds");

>>>     wallet.Balance -= req.Amount;
    await _db.SaveChangesAsync();
    await _payouts.SendAsync(wallet.UserId, req.Amount);
    return Ok();
}
```

## Secure
```csharp
[HttpPost("wallet/withdraw")]
public async Task<IActionResult> Withdraw(WithdrawRequest req)
{
    if (req.Amount <= 0) return BadRequest("Invalid amount");
    var userId = User.GetId();
+++     int updated = await _db.Wallets
+++         .Where(w => w.UserId == userId && w.Balance >= req.Amount)
+++         .ExecuteUpdateAsync(s => s.SetProperty(w => w.Balance, w => w.Balance - req.Amount));
+++     if (updated != 1)
        return BadRequest("Insufficient funds");

    await _payouts.SendAsync(userId, req.Amount);
    return Ok();
}
```

## Why
EF Core loads the wallet, the check runs in C#, and `SaveChangesAsync` writes `Balance = <old value - amount>`. Parallel withdrawals all load the same balance, all pass the check, and all trigger a payout, while the stored balance only drops once.

## Fix
`ExecuteUpdateAsync` (EF Core 7+) sends a single `UPDATE … SET Balance = Balance - @amount WHERE UserId = @id AND Balance >= @amount` to the database and returns the number of rows changed. The payout only happens when this request actually took the money. A `[ConcurrencyCheck]` or `rowversion` column on `Wallet` is the optimistic-locking alternative.
