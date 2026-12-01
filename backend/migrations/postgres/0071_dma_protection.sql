-- Kernel DMA Protection (IOMMU / VT-d / AMD-Vi) status recorded with boot attestations.
ALTER TABLE attestations
    ADD COLUMN IF NOT EXISTS dma_protection BOOLEAN NOT NULL DEFAULT FALSE;
