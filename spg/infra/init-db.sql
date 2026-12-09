-- Two databases and two users: spg-api cannot read the vault's tables and the vault cannot read the payment tables.
CREATE USER spg_app WITH PASSWORD 'spg_app_pw_change_me';
CREATE USER vault_app WITH PASSWORD 'vault_app_pw_change_me';
CREATE DATABASE spg_db OWNER spg_app;
CREATE DATABASE vault_db OWNER vault_app;
