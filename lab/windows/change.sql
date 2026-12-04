-- Mid-test change for the Windows pilot test: drop the index the proc seeks on (regression,
-- missing index, schema change) and add a duplicate pair (index hygiene).
USE PilotDb;
DROP INDEX IX_Orders_Customer ON dbo.Orders;
CREATE INDEX IX_Orders_Amount ON dbo.Orders (Amount);
CREATE INDEX IX_Orders_Amount_Dup ON dbo.Orders (Amount);
