class Check:
    id = ""
    title = ""
    category = ""
    full_only = False      # only runs in the "full" profile
    needs_root = False     # some controls need root; the check reports skips honestly

    def run(self, ctx):
        raise NotImplementedError
