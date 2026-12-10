// The published test cards the card vault accepts (vault/app/main.py). Keep in step with README.md and demo_store/app/main.py.
export const TEST_CARDS: [number: string, type: string, result: string][] = [
  ['4242 4242 4242 4242', 'Visa', 'Approved'],
  ['4111 1111 1111 1111', 'Visa', 'Approved'],
  ['5555 5555 5555 4444', 'Mastercard', 'Approved'],
  ['2223 0031 2200 3222', 'Mastercard (2-series)', 'Approved'],
  ['5200 8282 8282 8210', 'Mastercard debit', 'Approved'],
  ['4000 0566 5566 5556', 'Visa debit', 'Approved'],
  ['3782 8224 6310 005', 'American Express', 'Approved'],
  ['6011 1111 1111 1117', 'Discover', 'Approved'],
  ['3056 9300 0902 0004', 'Diners Club', 'Approved'],
  ['4000 0000 0000 0101', 'Visa (issued in US)', 'Approved, but the card country US adds 20 risk points'],
  ['4000 0000 0000 0002', 'Visa', 'Declined'],
  ['4000 0000 0000 9995', 'Visa (issued in US)', 'Declined: insufficient funds'],
  ['4000 0000 0000 9987', 'Visa (issued in US)', 'Declined: lost or stolen'],
  ['4000 0000 0000 0341', 'Visa (issued in US)', 'Bank answers late: UNKNOWN first, then SUCCEEDED'],
]
