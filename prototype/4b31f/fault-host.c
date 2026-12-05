#include "fault.h"
static FaultBook book;
void ft_note(unsigned k,int rc,uint32_t a,uint32_t b,uint32_t c){ft_save(&book,k,rc,a,b,c);}
