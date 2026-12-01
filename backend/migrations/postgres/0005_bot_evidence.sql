-- Gameplay evidence about computer-controlled slots (MatchPlayer.bot).
ALTER TABLE evidence ADD COLUMN bot BOOLEAN NOT NULL DEFAULT FALSE;
