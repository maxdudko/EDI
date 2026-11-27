ALTER TABLE evolution_runs
ADD COLUMN usage TEXT NOT NULL DEFAULT '{"blocked":false,"calls":0,"input_tokens":0,"output_tokens":0,"spent_usd":"0","steps":0}';
