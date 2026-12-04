-- M8 canary workload: ad-hoc statements that carry canary values (lab/canaries.txt) in every
-- place customer SQL carries data. Query Store captures them (QUERY_CAPTURE_MODE = ALL), and
-- the privacy scan (collector.scan --canaries) proves none of the values reached the repository.
USE WideWorldImporters;
SET NOCOUNT ON;
SELECT COUNT(*) AS c FROM Sales.Customers WHERE CustomerName = 'CNRY-STR-7f3a91';
SELECT COUNT(*) AS c FROM Sales.Customers WHERE CustomerName = N'CNRY-NSTR-b2c4d8';
SELECT COUNT(*) AS c FROM Sales.Customers WHERE CustomerName = N'CNRY-UNI-☃';
SELECT COUNT(*) AS c FROM Sales.Customers WHERE CustomerName = 'O''CNRY-ESC-19e5';
SELECT COUNT(*) AS c FROM Sales.Customers WHERE CustomerName LIKE '%CNRY-LIKE-a0b1%';
SELECT COUNT(*) AS c FROM Sales.Customers WHERE CustomerID = 918273645;
SELECT COUNT(*) AS c FROM Sales.Orders WHERE OrderID IN (807162534, 796051423);
SELECT COUNT(*) AS c FROM Sales.Orders WHERE $73519.86 < 0;
SELECT COUNT(*) AS c FROM Sales.Orders WHERE OrderID = 1 AND OrderDate = '1987-06-05';   -- PK seek: no missing-index suggestion
SELECT COUNT(*) AS c FROM Sales.Customers WHERE CAST(CustomerID AS bigint) = 0x3A2B1C0D9E8F7A6B;
SELECT COUNT(*) AS c FROM Sales.Customers WHERE CustomerName = 'x' /* CNRY-BLOCK-5d6e */;
SELECT COUNT(*) AS c FROM Sales.Customers -- CNRY-LINE-c3d4
WHERE CustomerID > 0;
SELECT COUNT(*) AS c FROM Sales.Customers WHERE CustomerName = 'CNRY-EMAIL-x@example.com';
SELECT JSON_VALUE(N'{"k":1}', '$.CNRY_JSON_e1f2') AS j;
DECLARE @s nvarchar(300) = N'SELECT COUNT(*) AS c FROM Sales.Customers WHERE CustomerName = ''CNRY-DYN-4a5b''';
EXEC (@s);
EXEC sp_executesql N'SELECT COUNT(*) AS c FROM Sales.Customers WHERE CustomerName = @n',
     N'@n nvarchar(100)', @n = N'CNRY-PARAM-6c7d';
GO
-- With QUOTED_IDENTIFIER OFF a "double-quoted" value is a string literal (a parse-time setting,
-- so it needs its own batch).
SET QUOTED_IDENTIFIER OFF;
GO
SELECT COUNT(*) AS c FROM Sales.Customers WHERE CustomerName = "CNRY-DQ-8e9f";
GO
SET QUOTED_IDENTIFIER ON;
GO
