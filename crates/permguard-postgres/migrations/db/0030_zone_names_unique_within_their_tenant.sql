ALTER TABLE permguard_zones DROP CONSTRAINT permguard_zones_name_key;
ALTER TABLE permguard_zones ADD CONSTRAINT permguard_zones_tenant_name_key
    UNIQUE (tenant, name);
UPDATE permguard_catalog_marks AS mark
    SET scope = 'zones/' || COALESCE(
        (SELECT zone.tenant FROM permguard_zones AS zone WHERE zone.name = mark.name),
        'application')
    WHERE mark.scope = 'zones';
UPDATE permguard_catalog_marks AS mark
    SET scope = 'paths/' || COALESCE(
        (SELECT zone.tenant FROM permguard_zones AS zone
         WHERE zone.name = split_part(mark.name, '/', 1)),
        'application')
    WHERE mark.scope = 'paths';
