ALTER TABLE `orders`
ADD `refunded_amount` integer DEFAULT 0 NOT NULL
CHECK (`refunded_amount` >= 0 AND `refunded_amount` <= `total_amount`);
--> statement-breakpoint
PRAGMA optimize;
