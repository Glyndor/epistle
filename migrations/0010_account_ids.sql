-- Expand only: names, subjects and primary keys remain authoritative.
ALTER TABLE bayes_token ADD COLUMN account_id UUID;
ALTER TABLE bayes_corpus ADD COLUMN account_id UUID;
ALTER TABLE bayes_learned ADD COLUMN account_id UUID;
ALTER TABLE bayes_learning ADD COLUMN account_id UUID;
ALTER TABLE auth_known_network ADD COLUMN account_id UUID;
ALTER TABLE auth_failure ADD COLUMN account_id UUID;
ALTER TABLE auth_ban ADD COLUMN account_id UUID;

CREATE INDEX bayes_token_account_id ON bayes_token (account_id);
CREATE INDEX bayes_corpus_account_id ON bayes_corpus (account_id);
CREATE INDEX bayes_learned_account_id ON bayes_learned (account_id);
CREATE INDEX bayes_learning_account_id ON bayes_learning (account_id);
CREATE INDEX auth_known_network_account_id_last_seen ON auth_known_network (account_id, last_seen);
CREATE INDEX auth_failure_account_id_seen_at ON auth_failure (account_id, seen_at);
CREATE INDEX auth_ban_account_id ON auth_ban (account_id);
