# SNP profile subset for genomic-record analysis

This directory contains 5,012 selected profiles from Darrell Ricke’s *11 Million SNP Profiles datasets* (2018), hosted by Harvard Dataverse. Each bundled `.txt` file stores two nucleotide strings on separate lines, with 39,108 characters per line. The study selected this subset and transformed the sequence data into dinucleotides for equality queries. The bundled text is the sequence input to that transformation. [Harvard Dataverse dataset](https://doi.org/10.7910/DVN/IDT8HZ) · [Prior SPADE genomic use case](https://eprint.iacr.org/2024/1387.pdf#page=18)

## AoS use case

A dinucleotide is an ordered pair of bases, such as `AG` or `CC`. Map the 16 ordered pairs over `A`, `C`, `G`, and `T` to distinct integers, using the same mapping for encryption and query-key issuance. An authorized query yields a mask over the encoded positions. The user can locate and count occurrences of the requested pair. Reproducing a position-specific SNP analysis requires the original locus order and pairing convention.

The browser lab supports a local demonstration. Load a TXT file, choose a sequence, set the pattern length to 2, and select up to 16 overlapping windows. The lab scans within the chosen line and reports one-based positions in that line. [DNA lab instructions](../../README.md#dna-lab)

## Citation and access

Ricke, D. (2018). *11 Million SNP Profiles datasets*. Harvard Dataverse. [DOI 10.7910/DVN/IDT8HZ](https://doi.org/10.7910/DVN/IDT8HZ)

Consult the source record for reuse terms and confirm that they cover redistribution of the derived subset.
