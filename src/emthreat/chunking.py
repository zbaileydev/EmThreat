'''
chunking.py

Chunking splits the sorted URL paths into blocks to run LCS on.
Data should be sorted before chunking so similar URLs land in the same block.
Each block is processed independently, which is what lets the work run in parallel.
'''

# Default number of blocks the input is split into.
BLOCK_SIZE = 20
# Smallest block worth comparing. Tiny blocks have too few pairs to find
# common substrings, so small inputs use fewer (or just one) block.
MIN_BLOCK_LENGTH = 50


def block_gen(results, block_count=BLOCK_SIZE):
    '''Split results into at most block_count contiguous blocks of near-equal size.

    Every item ends up in exactly one block, so small inputs and remainders are
    no longer dropped. Blocks hold at least MIN_BLOCK_LENGTH items when possible,
    so an input smaller than that becomes a single block. Empty blocks are never returned.

    [[url11, url12, ...], ..., [urln1, urln2, ...]]
    '''
    if not results:
        return []
    block_count = max(1, min(block_count, len(results) // MIN_BLOCK_LENGTH))
    base, extra = divmod(len(results), block_count)
    blocks = []
    start = 0
    for index in range(block_count):
        # The first `extra` blocks take one additional item.
        size = base + (1 if index < extra else 0)
        blocks.append(results[start:start + size])
        start += size
    return blocks
