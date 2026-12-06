-- The App Store category kind `ai` (local AI and machine learning, owner, 6 Dec 2026): feed
-- packages stored before it are sorted again, so packages tagged ai, llm or machine learning
-- move into it. mdm-api refills the column at start (mdm_db::feed_packages::fill_categories);
-- staging writes it anew at the next index refresh anyway.
UPDATE feed_packages SET category = NULL WHERE category IS NOT NULL;
