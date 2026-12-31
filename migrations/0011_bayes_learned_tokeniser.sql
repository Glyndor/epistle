-- The version of the tokeniser each lesson was counted with. Rows that exist
-- were counted with the legacy reading (version 1), which is what the default
-- says, so nothing is rewritten; a new lesson is counted with version 2 and
-- taking an old one back uses the reading it was counted with.

ALTER TABLE bayes_learned ADD COLUMN tokeniser SMALLINT NOT NULL DEFAULT 1;
ALTER TABLE bayes_learned ADD CONSTRAINT bayes_learned_tokeniser_known CHECK (tokeniser IN (1, 2));
