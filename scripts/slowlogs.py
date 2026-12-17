#!/usr/bin/env python3
# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

# Print logs that have gaps between them larger than the threshold - useful for
# finding slowdowns in the code where the thread is busy for long periods of
# time
# usage:
# tail -F logfile | python slowlogs.py 0.75

import sys, re
from datetime import datetime

THRESHOLD = 0.75

if len(sys.argv) > 1:
    THRESHOLD = float(sys.argv[1])

last = None
prevline = None

dt = re.compile(r"([0-9-]+ [0-9:.]+)")

for line in sys.stdin:
    match = dt.search(line)

    if match:
        try:
            current = datetime.fromisoformat(match.group(1))
        except ValueError:
            continue
        if last != None and (current - last).total_seconds() > THRESHOLD:
            print((current - last).total_seconds())
            print(prevline, end="")
            print(line)
        last = current
        prevline = line
