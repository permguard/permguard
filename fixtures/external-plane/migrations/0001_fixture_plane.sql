-- Copyright (c) 2022 Nitro Agility S.r.l.
-- SPDX-License-Identifier: Apache-2.0

-- How many receipts the Plane issued: one row, whichever instance counts.
CREATE TABLE fixture_issued (
    only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    issued bigint NOT NULL CHECK (issued > 0)
);
