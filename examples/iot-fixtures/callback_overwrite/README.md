# Callback overwrite control

The same field is assigned the copying callback and then replaced with a fixed-path callback before the object is passed to the caller. This source is compiled for static analysis only and is never executed. It tests whether a callback model mistakes an earlier, overwritten assignment for the value used at the call; it is not a general proof of correct reaching-definition analysis.
