-- Copyright (c) 2022 Nitro Agility S.r.l.
-- SPDX-License-Identifier: Apache-2.0

-- The root of the Host's audit queries was kept here, under the Host's own plane id, the nil UUID.
-- The Host keeps it in a table of its own: this table holds the Control Plane's spaces alone.
DELETE FROM permguard_cursor_roots WHERE plane_id = decode(repeat('00', 16), 'hex');
