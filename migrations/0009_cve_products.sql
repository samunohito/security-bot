CREATE TABLE `cve_products` (
	`cve` text PRIMARY KEY NOT NULL,
	`products` text NOT NULL,
	`fetched_at` integer NOT NULL
);
