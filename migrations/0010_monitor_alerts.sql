CREATE TABLE `monitor_alerts` (
	`key` text PRIMARY KEY NOT NULL,
	`kind` text NOT NULL,
	`label` text NOT NULL,
	`first_at` integer NOT NULL,
	`notified_at` integer NOT NULL
);
