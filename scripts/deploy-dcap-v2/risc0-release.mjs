// Operator-side pins. The V2 contract uses explicit owner-approved routes, never an SDK fallback.
export const risc0Release = {
  sdk: '3.2.0',
  selector: '0x2f34b762',
  previous: '0xe71e6620',
  submodule: 'bc57ee1bb953b5ac15518bd0b9dc251290d7c584',
};
export const rejectedSelectors = ['0x00000000', '0x73c457ba', '0xbb001d44', '0x242f9d5b',
  '0x8b38038c', risc0Release.previous];
