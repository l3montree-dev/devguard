-- without a threshold no recommendation is applied automatically, a recommendation without confidence reaches every
-- threshold
ALTER TABLE public.assets ALTER COLUMN recommendation_confidence_threshold DROP NOT NULL;
