# SIESTA hypnograms

This directory contains 590 hypnogram files derived from the SIESTA database. A hypnogram records sleep-stage labels in chronological order. Each bundled `.txt` file stores an ordered sequence of whitespace-separated integer labels. The files contain 692–1,154 entries each, and the observed labels are 1–7 and 10. Interpret the labels using the applicable codebook and the original recording metadata. [SIESTA database description](https://www.ofai.at/research/nn/siesta/database.html)

## AoS use case

Encode a hypnogram as an integer vector while preserving epoch order. The owner encrypts the vector, and the curator issues a query key for one sleep-stage label. The authorized user decodes a mask marking epochs with that label. From the mask, the user can count matching epochs, identify contiguous runs, and locate where the queried stage starts or ends. Converting epoch counts to time requires the epoch duration for the recording. [Prior SPADE hypnogram use case](https://eprint.iacr.org/2024/1387.pdf#page=16) · [AoS scheme guide](../../../../schemes/poulpy-aosh/README.md)

## Citation and access

Penzel, T., Glos, M., Garcia, C., Schoebel, C., and Fietze, I. (2011). “The SIESTA database and the SIESTA sleep analyzer.” *2011 Annual International Conference of the IEEE Engineering in Medicine and Biology Society*, pp. 8323–8326. IEEE. [DOI 10.1109/IEMBS.2011.6092052](https://doi.org/10.1109/IEMBS.2011.6092052)

This citation identifies the source. Confirm the original access and redistribution terms before sharing the files.
