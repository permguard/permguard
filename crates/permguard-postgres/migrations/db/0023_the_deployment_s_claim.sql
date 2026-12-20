ALTER TABLE permguard_deployment ADD COLUMN claimed boolean NOT NULL DEFAULT true;
ALTER TABLE permguard_deployment ALTER COLUMN claimed SET DEFAULT false;
