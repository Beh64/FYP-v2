#!/bin/sh
# Runs once, when a Postgres volume is first created. Creates ONE database and ONE user from the environment:
#   DB_NAME, DB_USER, DB_PASSWORD   (spg_db / spg_app on the app VM, vault_db / vault_app on the vault VM)
# Nothing is hard-coded. Changed a password in .env later? Run "docker compose down -v" so this runs again (deletes the data).
set -e
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -v db_user="$DB_USER" -v db_name="$DB_NAME" -v db_pw="$DB_PASSWORD" <<'EOSQL'
CREATE USER :"db_user" WITH PASSWORD :'db_pw';
CREATE DATABASE :"db_name" OWNER :"db_user";
REVOKE CONNECT ON DATABASE :"db_name" FROM PUBLIC;
EOSQL
