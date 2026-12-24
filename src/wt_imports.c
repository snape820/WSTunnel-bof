/*
 * wt_imports.c -- the only code that names an import directly.
 *
 * Every other file calls through g_imp[] with WI(Name)(...), because the
 * engine runs from a private copy of this image in which beacon's import
 * slots are not where an instruction-relative reference thinks they are
 * (see the imports block in wt.h). wt_fill_imports() copies each resolved
 * address into the table, which lives inside the image and is copied with it.
 *
 * The declarations take their prototypes from the SDK and from beacon.h, so
 * a call cannot disagree with the real signature.
 */#include "wt.h"

#define WT_DFR(lib, fn) DECLSPEC_IMPORT __typeof__(fn) lib##$##fn;
WT_WIN_IMPORTS(WT_DFR)

void *g_imp[WI_N];

void wt_fill_imports(void)
{
#define WT_FILL_(lib, fn) g_imp[WI_##fn] = (void *)lib##$##fn;
#define WT_FILL_B_(fn) g_imp[WI_##fn] = (void *)fn;
    WT_WIN_IMPORTS(WT_FILL_)
    WT_BEACON_IMPORTS(WT_FILL_B_)
#undef WT_FILL_
#undef WT_FILL_B_
}
