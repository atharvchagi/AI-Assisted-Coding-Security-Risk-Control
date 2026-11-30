const express = require('express');
const cors = require('cors');
const { listProducts } = require('./routes/products');
const { createOrder, listOrders } = require('./routes/orders');
const { deleteUser } = require('./routes/admin');
const { renderReceipt } = require('./routes/receipts');

const app = express();
app.use(express.json());
app.use(cors({ origin: true, credentials: true }));

app.get('/products', listProducts);
app.post('/orders', createOrder);
app.get('/orders/:userId', listOrders);
app.delete('/admin/users/:id', deleteUser);
app.post('/receipts', renderReceipt);

app.listen(3000);
