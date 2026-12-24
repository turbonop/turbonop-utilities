// An Objective-C class, for whether it was compiled with automatic reference
// counting (see build.cmd). It has no superclass, so that no SDK is needed.

__attribute__((objc_root_class))
@interface Holder {
    id held;
}
- (void)hold:(id)what;
@end

@implementation Holder
- (void)hold:(id)what {
    held = what;
}
@end
